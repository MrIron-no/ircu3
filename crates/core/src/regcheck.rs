//! Registration checks of the signed network config: iauthd-c's `iauth_xquery` module
//! built into the node. Each [`RegCheck`] names a services server, a query format ([`CheckKind`]) and how the query
//! holds registration. The irc layer runs them (`ircu3_irc::regcheck`); this module holds the config, its checks and
//! the query templates, which are pure and shared with `ircd network sign`.
//!
//! Network-wide by design: every node must run the same checks, as every ircu2 server forks the same iauthd-c
//! config. A node may only switch a check off for its own clients (`[registration] disable_checks` in its node
//! config), never add or change one.

use serde::{Deserialize, Serialize};

/// The most checks a config may hold (iauthd-c keeps a 32-bit mask per client; far fewer are ever configured).
pub const MAX_CHECKS: usize = 16;
/// The longest `name` of a check.
pub const MAX_CHECK_NAME: usize = 32;
/// The longest `custom` query template, in bytes.
pub const MAX_TEMPLATE: usize = 200;
/// The longest `timeout_ms` a check may have (registration itself times out well before).
pub const MAX_TIMEOUT_MS: u32 = 60_000;
/// A check's `timeout_ms` when the config leaves it out (`policy/mod.rs`'s 5 s).
pub const DEFAULT_TIMEOUT_MS: u32 = 5_000;

/// One registration check: a query to `server` with the registration data, and what its reply does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegCheck {
    /// For logs, `STATS` and a node's `disable_checks`: 1 to [`MAX_CHECK_NAME`] of `a-z`, `0-9`, `_` and `-`, unique.
    pub name: String,
    /// The services server asked, by its server name (a P10 server behind the border today).
    pub server: String,
    /// The query format and reply rules.
    pub kind: CheckKind,
    /// Soft: a timeout (or, with `on_unreachable = "accept"`, an unreachable server) releases it; hard: only a reply
    /// does. `verify` turns a soft hold hard on `MORE`.
    #[serde(default)]
    pub hold: CheckHold,
    /// How long a soft hold waits for the reply (1 to [`MAX_TIMEOUT_MS`]).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    /// Send only once capability negotiation ended (`CAP END`, so a SASL account is known): iauthd-c's
    /// `dronecheck`/`verify` behaviour. Off: send as soon as nick, user and lookups are done, as `combined` does.
    #[serde(default = "default_true")]
    pub wait_for_sasl: bool,
    /// What a server that cannot be asked means.
    #[serde(default)]
    pub on_unreachable: OnUnreachable,
    /// The query template of a `custom` check ([`Template`]); none for the built-in kinds.
    /// Always written (the binary form is positional), `null` in JSON for the built-in kinds.
    #[serde(default)]
    pub query: Option<String>,
}

fn default_timeout_ms() -> u32 {
    DEFAULT_TIMEOUT_MS
}

fn default_true() -> bool {
    true
}

/// The query format and reply rules of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckKind {
    /// iauthd-c `dronecheck`: `CHECK <nick> <user> <ip> <host> <account|*> :<realname>` (ccontrol's limits,
    /// dronescan).
    Dronecheck,
    /// iauthd-c `verify` (PR #2): `VERIFY …` with the same fields; `MORE` makes the hold hard.
    Verify,
    /// The config's `query` template, with the standard reply grammar.
    Custom,
}

/// How a check holds registration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckHold {
    #[default]
    Soft,
    Hard,
}

/// What an unreachable check server means for the client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnUnreachable {
    /// iauthd-c's `dronecheck` and `verify`: an unlinked service accepts the client.
    #[default]
    Accept,
    Reject,
}

/// The template of [`CheckKind::Dronecheck`] (iauthd-c `iauth_xquery.c`, PR #2), with the client certificate's
/// fingerprint before the account: without a certificate the query is iauthd-c's exactly, and the account stays the
/// word before the trailing realname (where ccontrol looks for it).
pub const DRONECHECK_TEMPLATE: &str =
    "CHECK {nick} {user} {ip} {host} {certfp} {account|*} :{realname}";
/// The template of [`CheckKind::Verify`] (iauthd-c PR #2), with the fingerprint as [`DRONECHECK_TEMPLATE`].
pub const VERIFY_TEMPLATE: &str =
    "VERIFY {nick} {user} {ip} {host} {certfp} {account|*} :{realname}";

/// The registration data a query is built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryFields<'a> {
    pub nick: &'a str,
    /// The user name as registration gives it (the ident, or `~` and the `USER` name).
    pub user: &'a str,
    pub ip: &'a str,
    /// The host name, or the IP when it has none.
    pub host: &'a str,
    /// The SASL account, if logged in.
    pub account: Option<&'a str>,
    pub realname: &'a str,
    /// The SHA-256 fingerprint of the client's TLS certificate (lowercase hex), empty without one.
    pub certfp: &'a str,
}

/// One piece of a parsed [`Template`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Nick,
    User,
    Ip,
    Host,
    Account,
    CertFp,
    Realname,
}

/// A query template: text with `{nick}`, `{user}`, `{ip}`, `{host}`, `{account|*}` (the account, or `*` without
/// one), `{certfp}` (the client certificate's SHA-256 fingerprint, empty without one) and `{realname}`, which may
/// appear only in the trailing parameter (after the first ` :`), so a realname with spaces can never shift the other
/// fields. `{{` and `}}` are literal braces. Before the trailing parameter, a field left empty leaves no empty word:
/// runs of spaces there are one space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pieces: Vec<Piece>,
}

impl Template {
    /// Parses and checks `text`: at most [`MAX_TEMPLATE`] bytes of printable text starting with a command word, known
    /// placeholders only, `{realname}` only in the trailing parameter.
    pub fn parse(text: &str) -> Result<Template, &'static str> {
        if text.is_empty() || text.len() > MAX_TEMPLATE {
            return Err("check query template is empty or too long");
        }
        if text.chars().any(char::is_control) {
            return Err("check query template holds a control character");
        }
        if text.starts_with([' ', ':', '{']) {
            return Err("check query template does not start with a command");
        }
        let trailing_at = text.find(" :");
        let mut pieces = Vec::new();
        let mut lit = String::new();
        let mut rest = text;
        let mut offset = 0;
        while let Some(c) = rest.chars().next() {
            match c {
                '{' if rest.starts_with("{{") => {
                    lit.push('{');
                    rest = &rest[2..];
                    offset += 2;
                    continue;
                }
                '}' if rest.starts_with("}}") => {
                    lit.push('}');
                    rest = &rest[2..];
                    offset += 2;
                    continue;
                }
                '}' => return Err("check query template has an unmatched '}'"),
                '{' => {
                    let Some(end) = rest.find('}') else {
                        return Err("check query template has an unmatched '{'");
                    };
                    let piece = match &rest[1..end] {
                        "nick" => Piece::Nick,
                        "user" => Piece::User,
                        "ip" => Piece::Ip,
                        "host" => Piece::Host,
                        "account|*" => Piece::Account,
                        "certfp" => Piece::CertFp,
                        "realname" => {
                            if trailing_at.is_none_or(|t| offset < t) {
                                return Err(
                                    "check query template has {realname} outside the trailing parameter",
                                );
                            }
                            Piece::Realname
                        }
                        _ => return Err("check query template has an unknown placeholder"),
                    };
                    if !lit.is_empty() {
                        pieces.push(Piece::Text(std::mem::take(&mut lit)));
                    }
                    pieces.push(piece);
                    rest = &rest[end + 1..];
                    offset += end + 1;
                    continue;
                }
                _ => {}
            }
            lit.push(c);
            rest = &rest[c.len_utf8()..];
            offset += c.len_utf8();
        }
        if !lit.is_empty() {
            pieces.push(Piece::Text(lit));
        }
        Ok(Template { pieces })
    }

    /// The query for `f`. A field that would break the line (a space outside the trailing parameter, which no nick,
    /// user, IP, host or account can hold) is not possible from registration data; a realname is cut at a line end.
    pub fn render(&self, f: &QueryFields) -> String {
        let mut out = String::new();
        for p in &self.pieces {
            match p {
                Piece::Text(t) => out.push_str(t),
                Piece::Nick => out.push_str(f.nick),
                Piece::User => out.push_str(f.user),
                Piece::Ip => out.push_str(f.ip),
                Piece::Host => out.push_str(f.host),
                Piece::Account => out.push_str(f.account.filter(|a| !a.is_empty()).unwrap_or("*")),
                Piece::CertFp => out.push_str(f.certfp),
                Piece::Realname => out.push_str(
                    f.realname
                        .split(['\r', '\n', '\0'])
                        .next()
                        .unwrap_or_default(),
                ),
            }
        }
        // No field before the trailing parameter holds a space, so its first ` :` starts the trailing parameter.
        let (head, tail) = out.split_at(out.find(" :").unwrap_or(out.len()));
        let mut words = head.split(' ').filter(|w| !w.is_empty());
        let mut collapsed = words.next().unwrap_or_default().to_string();
        for w in words {
            collapsed.push(' ');
            collapsed.push_str(w);
        }
        collapsed.push_str(tail);
        collapsed
    }
}

impl RegCheck {
    /// The template the check's queries are built from: the kind's, or the config's for `custom`.
    pub fn template(&self) -> Result<Template, &'static str> {
        match self.kind {
            CheckKind::Dronecheck => Template::parse(DRONECHECK_TEMPLATE),
            CheckKind::Verify => Template::parse(VERIFY_TEMPLATE),
            CheckKind::Custom => match &self.query {
                Some(q) => Template::parse(q),
                None => Err("custom check without a query template"),
            },
        }
    }

    /// What `NetConfig::check` asks of one check.
    pub fn check(&self) -> Result<(), &'static str> {
        if !check_name_ok(&self.name) {
            return Err("check name is not [a-z0-9_-]{1,32}");
        }
        if !crate::p10::server_name_ok(&self.server) {
            return Err("check server is not a server name");
        }
        if !(1..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err("check timeout_ms is not 1 to 60000");
        }
        if self.kind != CheckKind::Custom && self.query.is_some() {
            return Err("check query template on a built-in kind");
        }
        self.template().map(|_| ())
    }
}

/// A check name: 1 to [`MAX_CHECK_NAME`] of `a-z`, `0-9`, `_` and `-`.
pub fn check_name_ok(name: &str) -> bool {
    (1..=MAX_CHECK_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// What `NetConfig::check` asks of the checks: at most [`MAX_CHECKS`], each well formed, names unique.
pub fn check_all(checks: &[RegCheck]) -> Result<(), &'static str> {
    if checks.len() > MAX_CHECKS {
        return Err("too many registration checks");
    }
    let mut names = std::collections::BTreeSet::new();
    for c in checks {
        c.check()?;
        if !names.insert(c.name.as_str()) {
            return Err("duplicate registration check name");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(account: Option<&'static str>) -> QueryFields<'static> {
        QueryFields {
            nick: "alice",
            user: "~al",
            ip: "192.0.2.7",
            host: "host.example",
            account,
            realname: "Alice in :Wonderland",
            certfp: "",
        }
    }

    fn check(kind: CheckKind, query: Option<&str>) -> RegCheck {
        RegCheck {
            name: "limits".into(),
            server: "ccontrol.undernet.org".into(),
            kind,
            hold: CheckHold::Soft,
            timeout_ms: 5000,
            wait_for_sasl: true,
            on_unreachable: OnUnreachable::Accept,
            query: query.map(str::to_string),
        }
    }

    /// The built-in kinds write iauthd-c's queries (PR #2: the account or `*` before the trailing realname).
    #[test]
    fn built_in_kinds_render_iauthd_c_queries() {
        let t = check(CheckKind::Dronecheck, None)
            .template()
            .expect("template");
        assert_eq!(
            t.render(&fields(None)),
            "CHECK alice ~al 192.0.2.7 host.example * :Alice in :Wonderland"
        );
        assert_eq!(
            t.render(&fields(Some("Alice"))),
            "CHECK alice ~al 192.0.2.7 host.example Alice :Alice in :Wonderland"
        );
        let t = check(CheckKind::Verify, None).template().expect("template");
        assert_eq!(
            t.render(&fields(None)),
            "VERIFY alice ~al 192.0.2.7 host.example * :Alice in :Wonderland"
        );
    }

    /// A client certificate's fingerprint goes before the account (the account stays the word before the trailing
    /// realname); without one the query is iauthd-c's, with no empty word.
    #[test]
    fn the_certificate_fingerprint_is_in_the_query() {
        let fp = "ab".repeat(32);
        let mut f = fields(Some("Alice"));
        f.certfp = &fp;
        let t = check(CheckKind::Dronecheck, None)
            .template()
            .expect("template");
        assert_eq!(
            t.render(&f),
            format!("CHECK alice ~al 192.0.2.7 host.example {fp} Alice :Alice in :Wonderland")
        );
        let t = Template::parse("FOO fp={certfp} {nick}  :{realname} {certfp}").expect("ok");
        assert_eq!(
            t.render(&fields(None)),
            "FOO fp= alice :Alice in :Wonderland "
        );
        let t = Template::parse("FOO {certfp} {nick}").expect("ok");
        assert_eq!(t.render(&fields(None)), "FOO alice");
        assert_eq!(t.render(&f), format!("FOO {fp} alice"));
    }

    #[test]
    fn custom_templates_render_and_escape_braces() {
        let t =
            Template::parse("FOO {ip} {{x}} {nick}@{host} :{realname} ({account|*})").expect("ok");
        assert_eq!(
            t.render(&fields(Some("acct"))),
            "FOO 192.0.2.7 {x} alice@host.example :Alice in :Wonderland (acct)"
        );
        // A realname is cut at a line end.
        let mut f = fields(None);
        f.realname = "a\r\nQUIT";
        assert_eq!(
            Template::parse("X :{realname}").expect("ok").render(&f),
            "X :a"
        );
    }

    #[test]
    fn bad_templates_are_refused() {
        for (t, why) in [
            ("", "empty or too long"),
            ("X {realname}", "outside the trailing"),
            ("X {realname} :y", "outside the trailing"),
            ("X {bogus}", "unknown placeholder"),
            ("X {nick", "unmatched '{'"),
            ("X nick}", "unmatched '}'"),
            (":X", "does not start"),
            ("{nick} X", "does not start"),
            ("X\r\nQUIT", "control character"),
        ] {
            let err = Template::parse(t).expect_err(t);
            assert!(err.contains(why), "{t:?}: {err}");
        }
        assert!(Template::parse(&"X".repeat(MAX_TEMPLATE + 1)).is_err());
    }

    #[test]
    fn checks_are_checked() {
        assert_eq!(check(CheckKind::Dronecheck, None).check(), Ok(()));
        assert_eq!(check(CheckKind::Custom, Some("FOO {nick}")).check(), Ok(()));
        let with = |f: &dyn Fn(&mut RegCheck)| {
            let mut c = check(CheckKind::Dronecheck, None);
            f(&mut c);
            c.check()
        };
        assert!(with(&|c| c.name = "Limits".into()).is_err());
        assert!(with(&|c| c.name = String::new()).is_err());
        assert!(with(&|c| c.server = "nodot".into()).is_err());
        assert!(with(&|c| c.timeout_ms = 0).is_err());
        assert!(with(&|c| c.timeout_ms = MAX_TIMEOUT_MS + 1).is_err());
        assert!(with(&|c| c.query = Some("X".into())).is_err());
        assert!(with(&|c| c.kind = CheckKind::Custom).is_err());
        let two = [
            check(CheckKind::Dronecheck, None),
            check(CheckKind::Verify, None),
        ];
        assert_eq!(check_all(&two), Err("duplicate registration check name"));
        let many: Vec<RegCheck> = (0..=MAX_CHECKS)
            .map(|i| RegCheck {
                name: format!("c{i}"),
                ..check(CheckKind::Dronecheck, None)
            })
            .collect();
        assert_eq!(check_all(&many), Err("too many registration checks"));
    }

    /// The TOML form `ircd network sign` reads, with the defaults (`hold`, `timeout_ms`, `wait_for_sasl`,
    /// `on_unreachable`) left out.
    #[test]
    fn toml_form_with_defaults() {
        #[derive(Deserialize)]
        struct F {
            check: Vec<RegCheck>,
        }
        let f: F = toml_like(
            r#"{"check":[{"name":"limits","server":"ccontrol.undernet.org","kind":"dronecheck"},
                {"name":"v","server":"verify.undernet.org","kind":"verify","hold":"hard","timeout_ms":100,
                 "wait_for_sasl":false,"on_unreachable":"reject"}]}"#,
        );
        assert_eq!(f.check[0], check(CheckKind::Dronecheck, None));
        assert_eq!(f.check[1].hold, CheckHold::Hard);
        assert_eq!(f.check[1].on_unreachable, OnUnreachable::Reject);
        assert!(!f.check[1].wait_for_sasl);
    }

    fn toml_like<T: for<'de> Deserialize<'de>>(json: &str) -> T {
        serde_json::from_str(json).expect("parses")
    }
}
