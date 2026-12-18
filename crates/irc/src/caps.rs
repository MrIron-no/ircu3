//! IRCv3 capability negotiation (`CAP LS [302]`, `REQ`, `LIST`, `END`), sans-IO.
//!
//! Semantics follow the ircu2 IRCv3 fork's `m_cap.c`:
//! - `LS` and `REQ` from an unregistered client suspend registration until `END` ([`CapNegotiator::negotiating`]);
//! - `LS 302` (any version >= 302) turns on 302 mode for the rest of the connection: values are shown in `LS`
//!   (`sasl=PLAIN[,EXTERNAL]`) and `cap-notify` is enabled implicitly, hidden from `LS` and cannot be removed;
//! - `REQ` is atomic: one unknown or forbidden item NAKs the whole request, echoing the client's list;
//! - capability names match case-insensitively; replies list them in name order;
//! - a list that does not fit one 512-byte line is split, every line but the last carrying a `*` parameter;
//! - an unknown subcommand gets `410 ERR_UNKNOWNCAPCMD`; client-only subcommands (`ACK`, `NAK`, `NEW`, `DEL`) and a
//!   bare `CAP` are ignored.
//!
//! The negotiator never sends `CAP NEW`/`CAP DEL`. The capability set is static except `undernet.org/hydra`
//! ([`Cap::Hydra`], hydra.md), offered only on a connection the server treats as TLS ([`CapConfig::hydra`]), and
//! `undernet.org/resume` ([`Cap::Resume`], resume.md), offered only while [`CapConfig::resume`] says resume is enabled
//! for the connection: a client that negotiated before does not learn of them (no `CAP NEW` yet); one that enabled
//! them keeps them. Hydra's value (`standbys=<n>`) is a rule of the network that never changes at run time, so it
//! needs no `CAP NEW` either. A capability in [`CapConfig::locked`] cannot be removed: a `REQ` that would is refused
//! whole.

use serde::{Deserialize, Serialize};

use crate::config::CapToggles;
use crate::line::{IrcLine, MAX_BODY_BYTES, Trailing, truncate_to_fit};

/// Longest unknown subcommand echoed back in `410`.
const MAX_SUBCMD_ECHO: usize = 32;

/// A capability this server offers. Declared in name order, which is the order replies list them in.
///
/// IRCu's `capab.h` set (`account-notify`, `away-notify`, `chghost`, `echo-message`, `extended-join`,
/// `invite-notify`, `userhost-in-names`, `message-tags`, `server-time`, `account-tag`, `cap-notify`, `sasl`), the
/// labeled-response branch's `batch` and `labeled-response` (which depends on `batch`, as its `_CAP` entry says),
/// `multi-prefix` and ircu3's own vendor caps. Each but `cap-notify` and the vendor caps is switched by the
/// node's `[caps]` toggles ([`CapConfig::toggles`]). The IRCv3 extras of that no ircu2 branch has
/// (`setname`, `standard-replies`, `sts`) are offered only while the signed network config switches them on
/// (`NetFeatures`, all off by default; [`CapConfig::setname`], [`CapConfig::standard_replies`], [`CapConfig::sts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cap {
    AccountNotify,
    AccountTag,
    AwayNotify,
    Batch,
    CapNotify,
    Chghost,
    EchoMessage,
    ExtendedJoin,
    InviteNotify,
    LabeledResponse,
    MessageTags,
    MultiPrefix,
    Sasl,
    ServerTime,
    /// IRCv3 `setname` (<https://ircv3.net/specs/extensions/setname>): `SETNAME` lines of common-channel users.
    Setname,
    /// IRCv3 `standard-replies` (<https://ircv3.net/specs/extensions/standard-replies>): the client takes any
    /// `FAIL`/`WARN`/`NOTE`.
    StandardReplies,
    /// IRCv3 `sts` (<https://ircv3.net/specs/extensions/sts>): an informational capability (its value is the policy),
    /// listed only in `LS 302` and never accepted in `REQ`.
    Sts,
    /// `undernet.org/hydra` (hydra.md, the IRCv3 draft's `draft/hydra`): one session attached through several
    /// connections. Offered while [`CapConfig::hydra`] is set (a TLS connection); in `LS 302` with the value
    /// `standbys=<n>` ([`CapConfig::hydra_standbys`]).
    Hydra,
    /// `undernet.org/resume` (resume.md, spec `draft/resume-0.6`): session resumption with `RESUME` and `BRB`.
    /// Offered only while [`CapConfig::resume`] holds.
    Resume,
    UserhostInNames,
}

impl Cap {
    /// Every capability, in name order.
    pub const ALL: [Cap; 20] = [
        Cap::AccountNotify,
        Cap::AccountTag,
        Cap::AwayNotify,
        Cap::Batch,
        Cap::CapNotify,
        Cap::Chghost,
        Cap::EchoMessage,
        Cap::ExtendedJoin,
        Cap::InviteNotify,
        Cap::LabeledResponse,
        Cap::MessageTags,
        Cap::MultiPrefix,
        Cap::Sasl,
        Cap::ServerTime,
        Cap::Setname,
        Cap::StandardReplies,
        Cap::Sts,
        Cap::Hydra,
        Cap::Resume,
        Cap::UserhostInNames,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Cap::AccountNotify => "account-notify",
            Cap::AccountTag => "account-tag",
            Cap::AwayNotify => "away-notify",
            Cap::Batch => "batch",
            Cap::CapNotify => "cap-notify",
            Cap::Chghost => "chghost",
            Cap::EchoMessage => "echo-message",
            Cap::ExtendedJoin => "extended-join",
            Cap::InviteNotify => "invite-notify",
            Cap::LabeledResponse => "labeled-response",
            Cap::MessageTags => "message-tags",
            Cap::MultiPrefix => "multi-prefix",
            Cap::Sasl => "sasl",
            Cap::ServerTime => "server-time",
            Cap::Setname => "setname",
            Cap::StandardReplies => "standard-replies",
            Cap::Sts => "sts",
            Cap::Hydra => "undernet.org/hydra",
            Cap::Resume => "undernet.org/resume",
            Cap::UserhostInNames => "userhost-in-names",
        }
    }

    /// Case-insensitive lookup by name.
    pub fn from_name(name: &str) -> Option<Cap> {
        Cap::ALL
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(name))
    }

    /// The capabilities this one needs enabled with it (IRCu's `_CAP` `dependencies`): `labeled-response` needs
    /// `batch`. A `REQ` that would leave a capability without one of them is refused whole (`NAK`).
    pub fn dependencies(self) -> CapSet {
        match self {
            Cap::LabeledResponse => [Cap::Batch].into_iter().collect(),
            _ => CapSet::EMPTY,
        }
    }

    /// The set bit. Fixed per capability, independent of the name order (a [`CapSet`] is in the hot-reload handover
    /// blob): the capabilities that predate later additions keep theirs.
    fn bit(self) -> u32 {
        let index = match self {
            Cap::CapNotify => 0,
            Cap::MessageTags => 1,
            Cap::MultiPrefix => 2,
            Cap::Sasl => 3,
            Cap::ServerTime => 4,
            Cap::Hydra => 5,
            Cap::Resume => 6,
            Cap::AccountNotify => 7,
            Cap::AccountTag => 8,
            Cap::AwayNotify => 9,
            Cap::Batch => 10,
            Cap::Chghost => 11,
            Cap::EchoMessage => 12,
            Cap::ExtendedJoin => 13,
            Cap::InviteNotify => 14,
            Cap::LabeledResponse => 15,
            Cap::UserhostInNames => 16,
            Cap::Setname => 17,
            Cap::StandardReplies => 18,
            Cap::Sts => 19,
        };
        1 << index
    }
}

/// A set of [`Cap`]s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CapSet(u32);

impl CapSet {
    pub const EMPTY: CapSet = CapSet(0);

    pub fn contains(self, cap: Cap) -> bool {
        self.0 & cap.bit() != 0
    }

    pub fn insert(&mut self, cap: Cap) {
        self.0 |= cap.bit();
    }

    pub fn remove(&mut self, cap: Cap) {
        self.0 &= !cap.bit();
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Every member of `other` is in this set.
    pub fn is_superset(self, other: CapSet) -> bool {
        self.0 & other.0 == other.0
    }

    /// Members in name order.
    pub fn iter(self) -> impl Iterator<Item = Cap> {
        Cap::ALL.into_iter().filter(move |c| self.contains(*c))
    }
}

impl FromIterator<Cap> for CapSet {
    fn from_iter<I: IntoIterator<Item = Cap>>(iter: I) -> CapSet {
        let mut set = CapSet::EMPTY;
        for cap in iter {
            set.insert(cap);
        }
        set
    }
}

/// Server-wide settings the replies depend on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CapConfig<'a> {
    /// Advertise `PLAIN` in the `sasl` value (the node has an account backend offering it).
    pub sasl_plain: bool,
    /// Advertise `EXTERNAL` in the `sasl` value. Without `PLAIN` or `EXTERNAL` the `sasl` capability is not offered.
    pub sasl_external: bool,
    /// The relay backend (`[sasl] backend = "p10"`): the mechanisms the P10 services offer, comma-separated, which
    /// replace `sasl_plain` and `sasl_external`; empty while no services server can be asked (the capability is
    /// not offered then, as ircu2's `sasl_available`).
    pub sasl_relay: Option<&'a str>,
    /// Offer [`Cap::Hydra`]: the connection is on TLS (or one the server treats as secure). Without it the cap is
    /// neither listed nor accepted in `REQ`, since attach tokens and the mirrored stream must not travel in the clear.
    pub hydra: bool,
    /// The most standbys a Hydra session may have, shown as `undernet.org/hydra=standbys=<n>` in `LS 302` (not shown
    /// while 0).
    pub hydra_standbys: usize,
    /// Capabilities the connection may not remove now (a Hydra session needs `undernet.org/hydra`, `echo-message` and
    /// `message-tags` on every connection of it): a `REQ` removing one is refused whole.
    pub locked: CapSet,
    /// Offer [`Cap::Resume`] (`[resume] enabled` and, with `tls_only`, a TLS connection).
    pub resume: bool,
    /// The node's `[caps]` toggles (IRCu's `FEAT_CAP_*`): a capability switched off is neither listed nor accepted.
    /// The default is every capability on.
    pub toggles: CapToggles,
    /// Offer [`Cap::Setname`] (the network's `features.setname`).
    pub setname: bool,
    /// Offer [`Cap::StandardReplies`] (the network's `features.standard_replies`).
    pub standard_replies: bool,
    /// Offer [`Cap::Sts`] with this policy (the network's `features.sts` and the node's `[sts]` policy).
    pub sts: Option<StsPolicy>,
    /// The connection is on TLS: the `sts` value is the persistence policy (`duration`), else the upgrade policy
    /// (`port`).
    pub tls: bool,
}

/// The node's IRCv3 STS policy (`[sts]`, <https://ircv3.net/specs/extensions/sts>).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StsPolicy {
    /// The TLS port a plaintext client is told to use (`port=`).
    pub port: u16,
    /// How long a client keeps the policy, in seconds (`duration=`; `0` tells clients to drop it).
    pub duration_secs: u64,
    /// Advertise `preload` (the network agrees to be on clients' preload lists).
    pub preload: bool,
}

impl StsPolicy {
    /// The `sts` value: on TLS the persistence policy `duration=<secs>[,preload]`, else the upgrade policy
    /// `port=<port>` (the spec: "Servers MUST NOT send a duration over an insecure connection", "the `port` key …
    /// MUST be present on insecure connections").
    pub fn value(&self, tls: bool) -> String {
        if tls {
            let mut v = format!("duration={}", self.duration_secs);
            if self.preload {
                v.push_str(",preload");
            }
            v
        } else {
            format!("port={}", self.port)
        }
    }
}

impl CapConfig<'_> {
    /// `cap` is on offer under this config. `labeled-response` is offered only with `batch` (its dependency).
    pub fn offers(&self, cap: Cap) -> bool {
        let t = &self.toggles;
        match cap {
            Cap::Hydra => self.hydra,
            Cap::Resume => self.resume,
            Cap::CapNotify => true,
            Cap::AccountNotify => t.account_notify,
            Cap::AccountTag => t.account_tag,
            Cap::AwayNotify => t.away_notify,
            Cap::Batch => t.batch,
            Cap::Chghost => t.chghost,
            Cap::EchoMessage => t.echo_message,
            Cap::ExtendedJoin => t.extended_join,
            Cap::InviteNotify => t.invite_notify,
            Cap::LabeledResponse => t.labeled_response && t.batch,
            Cap::MessageTags => t.message_tags,
            Cap::MultiPrefix => t.multi_prefix,
            Cap::Sasl => {
                t.sasl
                    && match self.sasl_relay {
                        Some(mechanisms) => !mechanisms.is_empty(),
                        None => self.sasl_plain || self.sasl_external,
                    }
            }
            Cap::ServerTime => t.server_time,
            Cap::UserhostInNames => t.userhost_in_names,
            Cap::Setname => self.setname,
            Cap::StandardReplies => self.standard_replies,
            Cap::Sts => self.sts.is_some(),
        }
    }
}

/// Who the replies go to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapContext<'a> {
    /// Reply prefix.
    pub server: &'a str,
    /// The client's nick, or `*` before it has one.
    pub nick: &'a str,
    /// Registration has completed; `LS`/`REQ` no longer suspend it and `END` is ignored.
    pub registered: bool,
}

/// Per-connection negotiation state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapNegotiator {
    enabled: CapSet,
    v302: bool,
    negotiating: bool,
}

impl CapNegotiator {
    pub fn new() -> CapNegotiator {
        CapNegotiator::default()
    }

    /// Capabilities currently enabled for the client.
    pub fn enabled(&self) -> CapSet {
        self.enabled
    }

    pub fn has(&self, cap: Cap) -> bool {
        self.enabled.contains(cap)
    }

    /// Take `cap` away (the server no longer offers it to this connection).
    pub fn revoke(&mut self, cap: Cap) {
        self.enabled.remove(cap);
    }

    /// The client asked for `CAP LS 302` (or later) at some point.
    pub fn is_v302(&self) -> bool {
        self.v302
    }

    /// Registration is suspended until the client sends `CAP END`.
    pub fn negotiating(&self) -> bool {
        self.negotiating
    }

    /// Handle one `CAP` command given its parameters (subcommand first). Returns the reply lines.
    pub fn handle(&mut self, params: &[String], ctx: &CapContext, cfg: &CapConfig) -> Vec<IrcLine> {
        // Client text echoed in a 410 must be one short middle parameter.
        let Some(sub) = params
            .first()
            .and_then(|s| s.split(' ').find(|w| !w.is_empty()))
            .map(|w| truncate_to_fit(w.trim_start_matches(':'), MAX_SUBCMD_ECHO))
            .filter(|w| !w.is_empty())
        else {
            return Vec::new();
        };
        let arg = params.get(1).map(String::as_str);
        match sub.to_ascii_uppercase().as_str() {
            "LS" => self.ls(arg, ctx, cfg),
            "REQ" => self.req(arg, ctx, cfg),
            "LIST" => caplist(
                ctx,
                "LIST",
                self.enabled.iter().map(|c| c.name().to_string()),
            ),
            "END" => {
                if !ctx.registered {
                    self.negotiating = false;
                }
                Vec::new()
            }
            "ACK" | "NAK" | "NEW" | "DEL" => Vec::new(),
            _ => vec![reply(
                ctx.server,
                "410",
                vec![
                    ctx.nick.to_string(),
                    sub.to_string(),
                    "Unknown CAP subcommand".to_string(),
                ],
            )],
        }
    }

    fn ls(&mut self, version: Option<&str>, ctx: &CapContext, cfg: &CapConfig) -> Vec<IrcLine> {
        if !ctx.registered {
            self.negotiating = true;
        }
        if version.is_some_and(|v| atoi(v) >= 302) {
            self.v302 = true;
            self.enabled.insert(Cap::CapNotify);
        }
        // `sts` has meaning only with its value, which only `LS 302` shows.
        let items = Cap::ALL
            .into_iter()
            .filter(|&c| !(self.v302 && c == Cap::CapNotify) && cfg.offers(c))
            .filter(|&c| c != Cap::Sts || self.v302)
            .map(|c| match (c, cfg.sts) {
                (Cap::Sasl, _) if self.v302 => match cfg.sasl_relay {
                    Some(mechanisms) => format!("sasl={mechanisms}"),
                    None => format!(
                        "sasl={}",
                        crate::sasl::mechanisms(cfg.sasl_plain, cfg.sasl_external)
                    ),
                },
                (Cap::Sts, Some(policy)) => format!("sts={}", policy.value(cfg.tls)),
                (Cap::Hydra, _) if self.v302 && cfg.hydra_standbys > 0 => {
                    format!("{}=standbys={}", c.name(), cfg.hydra_standbys)
                }
                (c, _) => c.name().to_string(),
            });
        caplist(ctx, "LS", items)
    }

    fn req(&mut self, list: Option<&str>, ctx: &CapContext, cfg: &CapConfig) -> Vec<IrcLine> {
        if !ctx.registered {
            self.negotiating = true;
        }
        let list = list.unwrap_or("");
        let mut set = CapSet::EMPTY;
        let mut rem = CapSet::EMPTY;
        let mut ok = !list.trim().is_empty();
        for item in list.split_ascii_whitespace() {
            let (neg, name) = match item.strip_prefix('-') {
                Some(n) => (true, n),
                None => (false, item),
            };
            match Cap::from_name(name).filter(|c| neg || cfg.offers(*c)) {
                // cap-notify is sticky for 302 clients.
                Some(Cap::CapNotify) if neg && self.v302 => ok = false,
                // `sts` is informational: "Clients MUST NOT request this capability" (the spec), so it is refused.
                Some(Cap::Sts) => ok = false,
                Some(cap) if neg && cfg.locked.contains(cap) => ok = false,
                Some(cap) if neg => {
                    rem.insert(cap);
                    set.remove(cap);
                }
                Some(cap) => {
                    set.insert(cap);
                    rem.remove(cap);
                }
                None => ok = false,
            }
            if !ok {
                break;
            }
        }
        if !ok {
            return vec![nak(ctx, list)];
        }
        // IRCu's dependency check (the labeled-response branch's `cap_req`): a request that would leave an enabled
        // capability without one it depends on is refused whole.
        let mut result = self.enabled;
        for cap in set.iter() {
            result.insert(cap);
        }
        for cap in rem.iter() {
            result.remove(cap);
        }
        if result.iter().any(|c| !result.is_superset(c.dependencies())) {
            return vec![nak(ctx, list)];
        }
        self.enabled = result;
        let items = Cap::ALL.into_iter().filter_map(|c| {
            if rem.contains(c) {
                Some(format!("-{}", c.name()))
            } else if set.contains(c) {
                Some(c.name().to_string())
            } else {
                None
            }
        });
        caplist(ctx, "ACK", items)
    }
}

/// `CAP <nick> NAK :<the client's list>`, the list cut to fit.
fn nak(ctx: &CapContext, list: &str) -> IrcLine {
    let head = format!(":{} CAP {} NAK :\r\n", ctx.server, ctx.nick).len();
    let echo = truncate_to_fit(list, MAX_BODY_BYTES.saturating_sub(head));
    cap_reply(
        ctx.server,
        vec![ctx.nick.to_string(), "NAK".to_string(), echo.to_string()],
    )
}

/// C `atoi`: optional leading whitespace and sign, then digits; anything else stops. Saturates.
fn atoi(s: &str) -> i64 {
    let s = s.trim_start();
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let n = digits
        .bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0i64, |n, d| {
            n.saturating_mul(10).saturating_add(i64::from(d - b'0'))
        });
    if neg { -n } else { n }
}

fn reply(server: &str, command: &str, params: Vec<String>) -> IrcLine {
    IrcLine {
        prefix: Some(server.to_string()),
        command: command.to_string(),
        params,
        ..IrcLine::default()
    }
}

/// A `CAP` reply whose last parameter is always written as trailing (`CAP * ACK :sasl`), as IRCu's `m_cap.c` does.
fn cap_reply(server: &str, params: Vec<String>) -> IrcLine {
    IrcLine {
        trailing: Trailing::Always,
        ..reply(server, "CAP", params)
    }
}

/// `:server CAP nick <sub> [*] :<items>`, split over as many lines as needed to stay within 512 bytes.
fn caplist(ctx: &CapContext, sub: &str, items: impl IntoIterator<Item = String>) -> Vec<IrcLine> {
    // Header of a continuation line, the longest form, plus CRLF.
    let head = format!(":{} CAP {} {} * :\r\n", ctx.server, ctx.nick, sub).len();
    let budget = MAX_BODY_BYTES.saturating_sub(head);
    let line = |more: bool, text: String| {
        let mut params = vec![ctx.nick.to_string(), sub.to_string()];
        if more {
            params.push("*".to_string());
        }
        params.push(text);
        cap_reply(ctx.server, params)
    };
    let mut out = Vec::new();
    let mut cur = String::new();
    for item in items {
        // Always place at least one item per line so the loop makes progress.
        if !cur.is_empty() && cur.len() + 1 + item.len() > budget {
            out.push(line(true, std::mem::take(&mut cur)));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(&item);
    }
    out.push(line(false, cur));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const SRV: &str = "irc.example.net";

    /// The test config: an account backend offering `PLAIN` (the `sasl` capability is offered).
    fn with_plain() -> CapConfig<'static> {
        CapConfig {
            sasl_plain: true,
            ..CapConfig::default()
        }
    }

    /// Without a SASL backend (no mechanism: no `[policy]`) the `sasl` capability is neither listed nor accepted, as
    /// ircu2's is unavailable while no SASL server is linked (`sasl_available`).
    #[test]
    fn sasl_is_offered_only_with_a_mechanism() {
        let none = CapConfig::default();
        assert!(!none.offers(Cap::Sasl));
        let ls = cmd(&mut CapNegotiator::default(), &["LS", "302"], false, none);
        assert!(!ls[0].contains("sasl"), "{ls:?}");
        let req = cmd(&mut CapNegotiator::default(), &["REQ", "sasl"], false, none);
        assert!(req[0].contains(" NAK "), "{req:?}");
        let external = CapConfig {
            sasl_external: true,
            ..CapConfig::default()
        };
        let ls = cmd(
            &mut CapNegotiator::default(),
            &["LS", "302"],
            false,
            external,
        );
        assert!(ls[0].contains(" sasl=EXTERNAL"), "{ls:?}");
    }

    /// The relay backend: the services' mechanisms are the value; with none (no services server) the capability is not
    /// offered, whatever `PLAIN`/`EXTERNAL` say.
    #[test]
    fn the_relay_offers_the_services_mechanisms() {
        let relay = CapConfig {
            sasl_relay: Some("PLAIN,SCRAM-SHA-256"),
            ..with_plain()
        };
        let ls = cmd(&mut CapNegotiator::default(), &["LS", "302"], false, relay);
        assert!(ls[0].contains(" sasl=PLAIN,SCRAM-SHA-256 "), "{ls:?}");
        let down = CapConfig {
            sasl_relay: Some(""),
            ..with_plain()
        };
        assert!(!down.offers(Cap::Sasl));
        let req = cmd(&mut CapNegotiator::default(), &["REQ", "sasl"], false, down);
        assert!(req[0].contains(" NAK "), "{req:?}");
    }

    fn ctx(nick: &str, registered: bool) -> CapContext<'_> {
        CapContext {
            server: SRV,
            nick,
            registered,
        }
    }

    fn cmd(n: &mut CapNegotiator, args: &[&str], registered: bool, cfg: CapConfig) -> Vec<String> {
        let params: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        n.handle(&params, &ctx("*", registered), &cfg)
            .iter()
            .map(|l| String::from_utf8(l.format().expect("format")).expect("utf8"))
            .collect()
    }

    fn pre(n: &mut CapNegotiator, args: &[&str]) -> Vec<String> {
        cmd(n, args, false, with_plain())
    }

    #[test]
    fn capset_basics() {
        let mut s = CapSet::EMPTY;
        assert!(s.is_empty());
        s.insert(Cap::Sasl);
        s.insert(Cap::CapNotify);
        assert!(s.contains(Cap::Sasl));
        assert!(!s.contains(Cap::ServerTime));
        assert_eq!(
            s.iter().collect::<Vec<_>>(),
            vec![Cap::CapNotify, Cap::Sasl]
        );
        s.remove(Cap::Sasl);
        assert_eq!(s, [Cap::CapNotify].into_iter().collect());
        assert_eq!(Cap::from_name("SASL"), Some(Cap::Sasl));
        assert_eq!(Cap::from_name("Multi-Prefix"), Some(Cap::MultiPrefix));
        assert_eq!(Cap::from_name("bogus"), None);
        for c in Cap::ALL {
            assert_eq!(Cap::from_name(c.name()), Some(c));
        }
    }

    #[test]
    fn ls_legacy_lists_all_without_values() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["LS"]),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch cap-notify chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl server-time userhost-in-names\r\n"
            ]
        );
        assert!(n.negotiating());
        assert!(!n.is_v302());
        assert!(n.enabled().is_empty());
    }

    #[test]
    fn ls_302_shows_values_and_enables_cap_notify() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["LS", "302"]),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl=PLAIN server-time userhost-in-names\r\n"
            ]
        );
        assert!(n.is_v302());
        assert!(n.has(Cap::CapNotify));
        let ext = CapConfig {
            sasl_external: true,
            ..with_plain()
        };
        assert_eq!(
            cmd(&mut n, &["LS", "302"], false, ext),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl=PLAIN,EXTERNAL server-time userhost-in-names\r\n"
            ]
        );
    }

    /// The IRCv3 extras of (no ircu2 branch has them) are off unless the network switches them on:
    /// `setname` and `standard-replies` are then listed and accepted like any cap; `sts` is listed only in `LS 302`,
    /// with its value (<https://ircv3.net/specs/extensions/sts>: `port=` on a plaintext connection, `duration=` and
    /// `preload` on TLS), and refused in `REQ` ("Clients MUST NOT request this capability").
    #[test]
    fn ircv3_extras_are_offered_only_when_switched_on() {
        let policy = StsPolicy {
            port: 6697,
            duration_secs: 2_592_000,
            preload: true,
        };
        let on = CapConfig {
            setname: true,
            standard_replies: true,
            sts: Some(policy),
            ..with_plain()
        };
        let mut n = CapNegotiator::new();
        assert_eq!(
            cmd(&mut n, &["LS"], false, on),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch cap-notify chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl server-time setname standard-replies userhost-in-names\r\n"
            ]
        );
        assert_eq!(
            cmd(&mut n, &["LS", "302"], false, on),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl=PLAIN server-time setname standard-replies sts=port=6697 userhost-in-names\r\n"
            ]
        );
        let tls = CapConfig { tls: true, ..on };
        let ls = cmd(&mut n, &["LS", "302"], false, tls);
        assert!(ls[0].contains(" sts=duration=2592000,preload "), "{ls:?}");
        assert_eq!(
            cmd(&mut n, &["REQ", "setname standard-replies"], false, on),
            vec![":irc.example.net CAP * ACK :setname standard-replies\r\n"]
        );
        assert!(n.has(Cap::Setname) && n.has(Cap::StandardReplies));
        assert_eq!(
            cmd(&mut n, &["REQ", "sts"], false, on),
            vec![":irc.example.net CAP * NAK :sts\r\n"]
        );
        // Off (the default): neither listed nor accepted.
        let mut off = CapNegotiator::new();
        assert_eq!(
            pre(&mut off, &["REQ", "setname"]),
            vec![":irc.example.net CAP * NAK :setname\r\n"]
        );
        assert_eq!(
            pre(&mut off, &["REQ", "standard-replies"]),
            vec![":irc.example.net CAP * NAK :standard-replies\r\n"]
        );
        let no_policy = CapConfig { sts: None, ..on };
        assert!(!cmd(&mut off, &["LS", "302"], false, no_policy)[0].contains("sts"));
    }

    /// Hydra is offered only on TLS ([`CapConfig::hydra`]); `LS 302` shows the standby limit as its value, a legacy
    /// `LS` the bare name.
    #[test]
    fn hydra_is_offered_only_on_tls_with_its_standby_limit() {
        let tls = CapConfig {
            hydra: true,
            hydra_standbys: 3,
            ..with_plain()
        };
        let mut n = CapNegotiator::new();
        assert_eq!(
            cmd(&mut n, &["LS", "302"], false, tls),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl=PLAIN server-time undernet.org/hydra=standbys=3 userhost-in-names\r\n"
            ]
        );
        assert_eq!(
            cmd(
                &mut n,
                &["REQ", "undernet.org/hydra message-tags server-time"],
                false,
                tls
            ),
            vec![":irc.example.net CAP * ACK :message-tags server-time undernet.org/hydra\r\n"]
        );
        assert!(n.has(Cap::Hydra));
        let mut legacy = CapNegotiator::new();
        let ls = cmd(&mut legacy, &["LS"], false, tls);
        assert!(ls[0].contains(" undernet.org/hydra "), "{ls:?}");
        // Plaintext: not listed, and a REQ naming it is refused whole.
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["LS", "302"]),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl=PLAIN server-time userhost-in-names\r\n"
            ]
        );
        assert_eq!(
            pre(&mut n, &["REQ", "sasl undernet.org/hydra"]),
            vec![":irc.example.net CAP * NAK :sasl undernet.org/hydra\r\n"]
        );
        assert_eq!(n.enabled(), [Cap::CapNotify].into_iter().collect());
        assert_eq!(Cap::from_name("UNDERNET.ORG/HYDRA"), Some(Cap::Hydra));
    }

    /// A locked capability (a Hydra session's `undernet.org/hydra` and `message-tags`) cannot be removed: the whole
    /// `REQ` is refused; others still can, and naming a locked one without `-` is fine.
    #[test]
    fn locked_caps_cannot_be_removed() {
        let open = CapConfig {
            hydra: true,
            hydra_standbys: 3,
            ..with_plain()
        };
        let mut n = CapNegotiator::new();
        cmd(
            &mut n,
            &["REQ", "undernet.org/hydra message-tags server-time"],
            true,
            open,
        );
        let locked = CapConfig {
            locked: [Cap::Hydra, Cap::MessageTags].into_iter().collect(),
            ..open
        };
        for req in [
            "-undernet.org/hydra",
            "-message-tags",
            "-server-time -message-tags",
        ] {
            assert_eq!(
                cmd(&mut n, &["REQ", req], true, locked),
                vec![format!(":irc.example.net CAP * NAK :{req}\r\n")]
            );
        }
        assert!(n.has(Cap::Hydra) && n.has(Cap::MessageTags) && n.has(Cap::ServerTime));
        assert_eq!(
            cmd(&mut n, &["REQ", "-server-time message-tags"], true, locked),
            vec![":irc.example.net CAP * ACK :message-tags -server-time\r\n"]
        );
        // Unlocked (the connection left the session): removable again.
        assert_eq!(
            cmd(&mut n, &["REQ", "-undernet.org/hydra"], true, open),
            vec![":irc.example.net CAP * ACK :-undernet.org/hydra\r\n"]
        );
    }

    #[test]
    fn resume_is_offered_only_when_configured() {
        let on = CapConfig {
            hydra: true,
            resume: true,
            ..with_plain()
        };
        let mut n = CapNegotiator::new();
        assert_eq!(
            cmd(&mut n, &["LS", "302"], false, on),
            vec![
                ":irc.example.net CAP * LS :account-notify account-tag away-notify batch chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl=PLAIN server-time undernet.org/hydra undernet.org/resume userhost-in-names\r\n"
            ]
        );
        assert_eq!(
            cmd(&mut n, &["REQ", "undernet.org/resume"], false, on),
            vec![":irc.example.net CAP * ACK :undernet.org/resume\r\n"]
        );
        assert!(n.has(Cap::Resume));
        let off = CapConfig {
            hydra: true,
            ..with_plain()
        };
        let mut n = CapNegotiator::new();
        assert_eq!(
            cmd(&mut n, &["REQ", "undernet.org/resume"], false, off),
            vec![":irc.example.net CAP * NAK :undernet.org/resume\r\n"]
        );
        assert!(!n.has(Cap::Resume));
        assert_eq!(Cap::from_name("Undernet.org/Resume"), Some(Cap::Resume));
    }

    #[test]
    fn ls_version_parsed_like_atoi() {
        for (v, is302) in [
            ("301", false),
            ("302", true),
            ("303", true),
            ("302abc", true),
            ("x302", false),
            ("", false),
        ] {
            let mut n = CapNegotiator::new();
            pre(&mut n, &["LS", v]);
            assert_eq!(n.is_v302(), is302, "version {v:?}");
        }
        assert_eq!(atoi("  +42x"), 42);
        assert_eq!(atoi("-7"), -7);
        assert_eq!(atoi("99999999999999999999999"), i64::MAX);
    }

    #[test]
    fn v302_is_sticky_across_later_ls() {
        let mut n = CapNegotiator::new();
        pre(&mut n, &["LS", "302"]);
        let out = pre(&mut n, &["LS"]);
        assert!(out[0].contains("sasl=PLAIN"));
        assert!(n.is_v302());
    }

    #[test]
    fn ls_multiline_split_with_star() {
        let server = "s".repeat(440);
        let c = CapContext {
            server: &server,
            nick: "nick",
            registered: false,
        };
        let mut n = CapNegotiator::new();
        let lines = n.handle(
            &["LS".to_string(), "302".to_string()],
            &c,
            &CapConfig {
                sasl_external: true,
                ..with_plain()
            },
        );
        assert!(lines.len() > 1);
        let mut items = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            let wire = l.format().expect("each line fits 512");
            assert!(wire.len() <= MAX_BODY_BYTES);
            let last = i + 1 == lines.len();
            assert_eq!(l.params[1], "LS");
            assert_eq!(l.params.len(), if last { 3 } else { 4 });
            if !last {
                assert_eq!(l.params[2], "*");
            }
            items.extend(
                l.params
                    .last()
                    .expect("list")
                    .split(' ')
                    .map(str::to_string),
            );
        }
        assert_eq!(
            items,
            vec![
                "account-notify",
                "account-tag",
                "away-notify",
                "batch",
                "chghost",
                "echo-message",
                "extended-join",
                "invite-notify",
                "labeled-response",
                "message-tags",
                "multi-prefix",
                "sasl=PLAIN,EXTERNAL",
                "server-time",
                "userhost-in-names"
            ]
        );
    }

    #[test]
    fn caplist_splits_long_lists_within_limit() {
        let c = ctx("somenick", false);
        let items: Vec<String> = (0..200)
            .map(|i| format!("vendor.example/cap-{i}"))
            .collect();
        let lines = caplist(&c, "LS", items.clone());
        assert!(lines.len() >= 2);
        let mut got = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            let wire = l.format().expect("fits");
            assert!(wire.len() <= MAX_BODY_BYTES);
            let last = i + 1 == lines.len();
            assert_eq!(l.params.get(2).map(String::as_str) == Some("*"), !last);
            got.extend(
                l.params
                    .last()
                    .expect("list")
                    .split(' ')
                    .map(str::to_string),
            );
        }
        assert_eq!(got, items);
        // Lines before the last are packed: the next item would not have fit.
        let first = lines[0].format().expect("fits").len();
        assert!(first + " vendor.example/cap-199".len() > MAX_BODY_BYTES);
    }

    #[test]
    fn req_ack_enables() {
        let mut n = CapNegotiator::new();
        pre(&mut n, &["LS", "302"]);
        assert_eq!(
            pre(&mut n, &["REQ", "sasl server-time"]),
            vec![":irc.example.net CAP * ACK :sasl server-time\r\n"]
        );
        assert!(n.has(Cap::Sasl) && n.has(Cap::ServerTime));
        assert_eq!(
            pre(&mut n, &["REQ", "MESSAGE-TAGS"]),
            vec![":irc.example.net CAP * ACK :message-tags\r\n"]
        );
        assert!(n.has(Cap::MessageTags));
    }

    #[test]
    fn req_removal_with_minus() {
        let mut n = CapNegotiator::new();
        pre(&mut n, &["REQ", "sasl multi-prefix"]);
        assert_eq!(
            pre(&mut n, &["REQ", "-sasl"]),
            vec![":irc.example.net CAP * ACK :-sasl\r\n"]
        );
        assert!(!n.has(Cap::Sasl));
        assert!(n.has(Cap::MultiPrefix));
    }

    #[test]
    fn req_last_mention_wins_and_dedups() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["REQ", "sasl -sasl server-time server-time"]),
            vec![":irc.example.net CAP * ACK :-sasl server-time\r\n"]
        );
        assert!(!n.has(Cap::Sasl));
    }

    #[test]
    fn req_atomic_nak_on_unknown() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["REQ", "sasl bogus server-time"]),
            vec![":irc.example.net CAP * NAK :sasl bogus server-time\r\n"]
        );
        assert!(n.enabled().is_empty());
        // Suspends registration even when NAKed.
        assert!(n.negotiating());
    }

    #[test]
    fn req_nak_cap_notify_removal_for_302_only() {
        let mut n = CapNegotiator::new();
        pre(&mut n, &["LS", "302"]);
        assert_eq!(
            pre(&mut n, &["REQ", "-cap-notify"]),
            vec![":irc.example.net CAP * NAK :-cap-notify\r\n"]
        );
        assert!(n.has(Cap::CapNotify));

        let mut legacy = CapNegotiator::new();
        pre(&mut legacy, &["REQ", "cap-notify"]);
        assert!(legacy.has(Cap::CapNotify));
        assert_eq!(
            pre(&mut legacy, &["REQ", "-cap-notify"]),
            vec![":irc.example.net CAP * ACK :-cap-notify\r\n"]
        );
        assert!(!legacy.has(Cap::CapNotify));
    }

    #[test]
    fn req_empty_is_nak() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["REQ"]),
            vec![":irc.example.net CAP * NAK :\r\n"]
        );
        assert_eq!(
            pre(&mut n, &["REQ", "  "]),
            vec![":irc.example.net CAP * NAK :  \r\n"]
        );
        assert!(n.enabled().is_empty());
    }

    #[test]
    fn req_tolerates_extra_whitespace() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["REQ", " sasl  server-time "]),
            vec![":irc.example.net CAP * ACK :sasl server-time\r\n"]
        );
    }

    #[test]
    fn req_bare_minus_is_nak() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["REQ", "-"]),
            vec![":irc.example.net CAP * NAK :-\r\n"]
        );
    }

    #[test]
    fn nak_echo_truncated_to_fit() {
        let mut n = CapNegotiator::new();
        let long = "x".repeat(600);
        let out = n.handle(
            &["REQ".to_string(), long],
            &ctx("nick", false),
            &with_plain(),
        );
        let wire = out[0].format().expect("fits");
        // The `:` trailing marker is always written, so the echo fills the line exactly.
        assert_eq!(wire.len(), MAX_BODY_BYTES);
        assert!(wire.starts_with(b":irc.example.net CAP nick NAK :xxx"));
    }

    #[test]
    fn cap_replies_always_use_trailing_like_ircu() {
        // m_cap.c: "%C %s :%s" / "%C NAK :%s" — the ':' is written even for a single token.
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["REQ", "sasl"]),
            vec![":irc.example.net CAP * ACK :sasl\r\n"]
        );
        assert_eq!(
            pre(&mut n, &["REQ", "nope"]),
            vec![":irc.example.net CAP * NAK :nope\r\n"]
        );
        assert_eq!(
            pre(&mut n, &["LIST"]),
            vec![":irc.example.net CAP * LIST :sasl\r\n"]
        );
        let mut legacy = CapNegotiator::new();
        let ls = pre(&mut legacy, &["LS"]);
        assert!(ls.iter().all(|l| l.contains(" LS :")), "{ls:?}");
        // Continuation lines too.
        for l in caplist(
            &ctx("nick", false),
            "LS",
            (0..100).map(|i| format!("x{i:0>20}")),
        ) {
            assert_eq!(l.trailing, Trailing::Always);
        }
    }

    #[test]
    fn list_shows_enabled() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["LIST"]),
            vec![":irc.example.net CAP * LIST :\r\n"]
        );
        pre(&mut n, &["REQ", "server-time sasl"]);
        assert_eq!(
            pre(&mut n, &["LIST"]),
            vec![":irc.example.net CAP * LIST :sasl server-time\r\n"]
        );
        let mut v = CapNegotiator::new();
        pre(&mut v, &["LS", "302"]);
        assert_eq!(
            pre(&mut v, &["LIST"]),
            vec![":irc.example.net CAP * LIST :cap-notify\r\n"]
        );
    }

    #[test]
    fn list_does_not_suspend_registration() {
        let mut n = CapNegotiator::new();
        pre(&mut n, &["LIST"]);
        assert!(!n.negotiating());
    }

    #[test]
    fn end_unblocks_registration() {
        let mut n = CapNegotiator::new();
        assert!(!n.negotiating());
        pre(&mut n, &["LS", "302"]);
        assert!(n.negotiating());
        pre(&mut n, &["REQ", "sasl"]);
        assert!(n.negotiating());
        assert!(pre(&mut n, &["END"]).is_empty());
        assert!(!n.negotiating());
        assert!(n.has(Cap::Sasl));
    }

    #[test]
    fn registered_client_never_suspends() {
        let mut n = CapNegotiator::new();
        let cfg = with_plain();
        cmd(&mut n, &["LS", "302"], true, cfg);
        cmd(&mut n, &["REQ", "multi-prefix"], true, cfg);
        assert!(!n.negotiating());
        assert!(n.has(Cap::MultiPrefix));
        assert!(cmd(&mut n, &["END"], true, cfg).is_empty());
    }

    #[test]
    fn unknown_subcommand_410_and_client_subcommands_ignored() {
        let mut n = CapNegotiator::new();
        assert_eq!(
            pre(&mut n, &["FOO"]),
            vec![":irc.example.net 410 * FOO :Unknown CAP subcommand\r\n"]
        );
        for sub in ["ACK", "NAK", "NEW", "DEL", "ack"] {
            assert!(pre(&mut n, &[sub, "sasl"]).is_empty());
        }
        assert!(pre(&mut n, &[]).is_empty());
        assert!(n.enabled().is_empty());
        assert!(!n.negotiating());
    }

    #[test]
    fn odd_subcommands_echo_one_short_token() {
        let mut n = CapNegotiator::new();
        assert!(pre(&mut n, &[""]).is_empty());
        assert!(pre(&mut n, &[" : "]).is_empty());
        assert_eq!(
            pre(&mut n, &[":foo bar"]),
            vec![":irc.example.net 410 * foo :Unknown CAP subcommand\r\n"]
        );
        let long = "Z".repeat(300);
        let out = pre(&mut n, &[&long]);
        assert_eq!(
            out,
            vec![format!(
                ":irc.example.net 410 * {} :Unknown CAP subcommand\r\n",
                "Z".repeat(MAX_SUBCMD_ECHO)
            )]
        );
    }

    #[test]
    fn subcommands_case_insensitive() {
        let mut n = CapNegotiator::new();
        assert_eq!(pre(&mut n, &["ls", "302"]).len(), 1);
        pre(&mut n, &["req", "sasl"]);
        assert!(n.has(Cap::Sasl));
        pre(&mut n, &["end"]);
        assert!(!n.negotiating());
    }

    #[test]
    fn full_flow_with_nick() {
        let mut n = CapNegotiator::new();
        let c = ctx("alice", false);
        let cfg = with_plain();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let out = n.handle(&s(&["LS", "302"]), &c, &cfg);
        assert_eq!(out[0].params[0], "alice");
        let out = n.handle(
            &s(&["REQ", "message-tags server-time sasl multi-prefix"]),
            &c,
            &cfg,
        );
        assert_eq!(
            String::from_utf8(out[0].format().expect("fmt")).expect("utf8"),
            ":irc.example.net CAP alice ACK :message-tags multi-prefix sasl server-time\r\n"
        );
        n.handle(&s(&["END"]), &c, &cfg);
        assert!(!n.negotiating());
        assert_eq!(n.enabled().iter().count(), 5);
    }

    #[test]
    fn serde_roundtrip() {
        let mut n = CapNegotiator::new();
        pre(&mut n, &["LS", "302"]);
        pre(&mut n, &["REQ", "sasl"]);
        let json = serde_json::to_string(&n).expect("ser");
        let back: CapNegotiator = serde_json::from_str(&json).expect("de");
        assert_eq!(back, n);
    }

    proptest! {
        #[test]
        fn arbitrary_input_never_panics_and_lines_format(
            params in proptest::collection::vec("[ -~]{0,40}", 0..4),
            nick in "[a-z*]{1,9}",
            registered: bool,
            external: bool,
        ) {
            let mut n = CapNegotiator::new();
            let c = CapContext { server: SRV, nick: &nick, registered };
            let cfg = CapConfig { sasl_external: external, hydra: registered, resume: external, ..with_plain() };
            // Parameters that could have arrived on one wire line.
            let wire_shaped = params.iter().enumerate().all(|(i, p)| {
                i + 1 == params.len() || (!p.is_empty() && !p.contains(' ') && !p.starts_with(':'))
            });
            for _ in 0..2 {
                for l in n.handle(&params, &c, &cfg) {
                    if wire_shaped {
                        let wire = l.format();
                        prop_assert!(wire.is_ok(), "{:?} -> {:?}", l, wire);
                    }
                }
            }
            if registered {
                prop_assert!(!n.negotiating());
            }
        }
    }
}
