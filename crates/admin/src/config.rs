//! `admin.toml`: what `ircu3-admin` listens on, the hub it talks to, its users, and the start-up checks.
//!
//! ```toml
//! listen = "127.0.0.1:8091"                        # non-loopback needs tls_cert and tls_key
//! hub_url = "http://127.0.0.1:8080"                # the hub's admin API; loopback unless allow_remote_hub
//! hub_token_file = "/etc/ircu3-admin/hub.token"    # the hub's admin_token, mode 0600
//! audit_log = "/var/lib/ircu3-admin/audit.jsonl"
//!
//! [[user]]
//! name = "alice"
//! password = "$argon2id$v=19$..."                  # ircu3-admin hash-password
//! role = "admin"                                   # or "viewer"
//! ```
//!
//! Without any `[[user]]` there is no login: allowed only on a loopback `listen` with `read_only = true`.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;

use crate::session::{Role, User};

/// The default `listen`.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8091";
/// The default `session_idle_minutes`.
pub const DEFAULT_SESSION_IDLE_MINUTES: u64 = 30;
/// The longest `session_idle_minutes`, and the absolute lifetime of every session.
pub const SESSION_MAX: Duration = Duration::from_secs(12 * 3600);

/// What the app needs, however it is started: from `admin.toml` ([`load`]) or built in-process (the test harness).
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// The hub's admin API base URL, e.g. `http://127.0.0.1:8080`.
    pub hub_url: String,
    /// The hub's `admin_token`, sent as `Authorization: Bearer`; `None` for a hub without one.
    pub hub_token: Option<String>,
    /// The network admin key file (`netadmin::read_secret`, mode 0600): read for each "Sign and apply" by an admin;
    /// never sent to the browser or the hub. Without it, or when its public key is not the running config's
    /// `admin_key`, drafts and reviews work and apply is disabled.
    pub network_admin_key: Option<PathBuf>,
    /// The audit log (JSON lines); `None`: not kept.
    pub audit_log: Option<PathBuf>,
    /// Where each user's map layout is kept; `None`: in memory only.
    pub layout_file: Option<PathBuf>,
    /// Nothing may be changed through the UI.
    pub read_only: bool,
    /// Who may log in. Empty: no login, every browser on the listener is let in (role admin unless `read_only`).
    pub users: Vec<User>,
    /// A session ends after this long without a request (at the latest after [`SESSION_MAX`]).
    pub session_idle: Duration,
    /// Host names (besides IP literals and `localhost`) the UI may be reached by.
    pub public_names: Vec<String>,
    /// The listener serves TLS: cookies get `Secure`, the page origin is `https://`.
    pub tls: bool,
}

impl AppConfig {
    /// A read-only app without logins for `hub_url` (the test harness's form).
    pub fn local(hub_url: &str, hub_token: Option<String>) -> AppConfig {
        AppConfig {
            hub_url: hub_url.trim_end_matches('/').to_string(),
            hub_token,
            network_admin_key: None,
            audit_log: None,
            layout_file: None,
            read_only: true,
            users: Vec::new(),
            session_idle: Duration::from_secs(DEFAULT_SESSION_IDLE_MINUTES * 60),
            public_names: Vec::new(),
            tls: false,
        }
    }
}

/// How the binary serves the app.
#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub listen: SocketAddr,
    /// `(certificate chain, private key)` PEM files; required off loopback.
    pub tls: Option<(PathBuf, PathBuf)>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default = "default_listen")]
    listen: String,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    hub_url: String,
    hub_token_file: Option<PathBuf>,
    #[serde(default)]
    allow_remote_hub: bool,
    network_admin_key: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    layout_file: Option<PathBuf>,
    #[serde(default)]
    read_only: bool,
    #[serde(default = "default_idle")]
    session_idle_minutes: u64,
    #[serde(default)]
    public_name: Vec<String>,
    #[serde(default)]
    user: Vec<FileUser>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileUser {
    name: String,
    password: String,
    role: Role,
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_string()
}

fn default_idle() -> u64 {
    DEFAULT_SESSION_IDLE_MINUTES
}

/// Reads and checks `admin.toml` at `path`.
pub fn load(path: &Path) -> anyhow::Result<(ServeConfig, AppConfig)> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("{}: cannot read", path.display()))?;
    parse(&text, path.parent().unwrap_or(Path::new(".")))
        .with_context(|| path.display().to_string())
}

/// Parses and checks the text of an `admin.toml`; relative paths in it are relative to `dir`.
pub fn parse(text: &str, dir: &Path) -> anyhow::Result<(ServeConfig, AppConfig)> {
    let f: File = toml::from_str(text)?;
    let at = |p: &Path| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            dir.join(p)
        }
    };

    let listen: SocketAddr = f
        .listen
        .parse()
        .with_context(|| format!("listen = {:?} is not an address:port", f.listen))?;
    let tls = match (&f.tls_cert, &f.tls_key) {
        (Some(c), Some(k)) => Some((at(c), at(k))),
        (None, None) => None,
        _ => bail!("tls_cert and tls_key go together"),
    };
    ensure!(
        listen.ip().is_loopback() || tls.is_some(),
        "listen = {listen} is not a loopback address: set tls_cert and tls_key (the UI carries passwords and \
         session cookies)"
    );

    let hub_url = check_hub_url(&f.hub_url, f.allow_remote_hub)?;
    let hub_token = f
        .hub_token_file
        .as_deref()
        .map(|p| read_private(&at(p), "hub_token_file"))
        .transpose()?;
    let network_admin_key = f.network_admin_key.as_deref().map(at);
    if let Some(key) = &network_admin_key {
        check_private(key, "network_admin_key")?;
    }

    ensure!(
        (1..=SESSION_MAX.as_secs() / 60).contains(&f.session_idle_minutes),
        "session_idle_minutes = {}: expected 1 to {}",
        f.session_idle_minutes,
        SESSION_MAX.as_secs() / 60
    );
    let users = users(f.user)?;
    if users.is_empty() {
        ensure!(
            listen.ip().is_loopback() && f.read_only,
            "no [[user]]: without logins the UI must listen on loopback with read_only = true"
        );
    }
    for name in &f.public_name {
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'),
            "public_name {name:?} is not a host name"
        );
    }

    Ok((
        ServeConfig {
            listen,
            tls: tls.clone(),
        },
        AppConfig {
            hub_url,
            hub_token,
            network_admin_key,
            audit_log: f.audit_log.as_deref().map(at),
            layout_file: f.layout_file.as_deref().map(at),
            read_only: f.read_only,
            users,
            session_idle: Duration::from_secs(f.session_idle_minutes * 60),
            public_names: f
                .public_name
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect(),
            tls: tls.is_some(),
        },
    ))
}

/// `url` without a trailing `/`, if it is an `http(s)://` URL whose host is a loopback IP literal or `localhost`
/// (any IP literal with `allow_remote`; the hub's admin API refuses host names, against DNS rebinding).
fn check_hub_url(url: &str, allow_remote: bool) -> anyhow::Result<String> {
    let url = url.trim().trim_end_matches('/');
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .with_context(|| format!("hub_url = {url:?} is not an http:// or https:// URL"))?;
    ensure!(
        !rest.contains('/'),
        "hub_url = {url:?}: give the admin API's base URL, without a path"
    );
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => rest.rsplit_once(':').map_or(rest, |(h, _)| h),
    };
    let ip = host.parse::<IpAddr>().ok();
    let loopback = host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback());
    ensure!(
        loopback || (allow_remote && ip.is_some()),
        "hub_url = {url:?}: the hub must be on this host (loopback); set allow_remote_hub = true for a hub \
         reached by IP address on a private network"
    );
    Ok(url.to_string())
}

/// Refuses a file that group or others may read (`mode & 0o077`), as ssh does with private keys.
fn check_private(path: &Path, what: &str) -> anyhow::Result<()> {
    match ircu3_host::config::loose_mode(path) {
        Ok(None) => Ok(()),
        Ok(Some(mode)) => bail!(
            "{what} {}: accessible by group or others (mode {mode:o}); chmod 600 it",
            path.display()
        ),
        Err(e) => bail!("{what} {}: {e}", path.display()),
    }
}

/// The trimmed first line of a private file ([`check_private`]).
fn read_private(path: &Path, what: &str) -> anyhow::Result<String> {
    check_private(path, what)?;
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("{what} {}: cannot read", path.display()))?;
    let token = text.lines().next().unwrap_or_default().trim().to_string();
    ensure!(!token.is_empty(), "{what} {}: empty", path.display());
    Ok(token)
}

fn users(entries: Vec<FileUser>) -> anyhow::Result<Vec<User>> {
    let mut users: Vec<User> = Vec::new();
    for u in entries {
        ensure!(
            !u.name.is_empty()
                && u.name.len() <= 64
                && u.name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b)),
            "[[user]] name {:?}: 1 to 64 letters, digits, '-', '_', '.' or '@'",
            u.name
        );
        ensure!(
            !users.iter().any(|o| o.name.eq_ignore_ascii_case(&u.name)),
            "[[user]] {:?} is listed twice",
            u.name
        );
        ircu3_host::auth::check_phc(&u.password)
            .map_err(|e| anyhow::anyhow!("[[user]] {:?} password: {e}", u.name))?;
        if ircu3_host::auth::weak_params(&u.password) {
            tracing::warn!(user = %u.name, "password hash has weak argon2 parameters; rehash it");
        }
        users.push(User {
            name: u.name,
            password_hash: u.password,
            role: u.role,
        });
    }
    Ok(users)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$aXJjdTMtdGVzdC1zYWx0$Hc1Fs1JdSqU6Q8DPAI8TBDGu9Hn5GbrnAjeO5WbRHN0";

    fn base() -> String {
        format!(
            "hub_url = \"http://127.0.0.1:8080/\"\n[[user]]\nname = \"alice\"\npassword = \"{PHC}\"\nrole = \"admin\"\n"
        )
    }

    #[test]
    fn minimal_file_with_a_user() {
        let (serve, app) = parse(&base(), Path::new("/etc")).expect("valid");
        assert_eq!(serve.listen.to_string(), DEFAULT_LISTEN);
        assert!(serve.tls.is_none());
        assert_eq!(app.hub_url, "http://127.0.0.1:8080");
        assert_eq!(app.users.len(), 1);
        assert_eq!(app.users[0].role, Role::Admin);
        assert!(!app.read_only && !app.tls);
        assert_eq!(app.session_idle, Duration::from_secs(30 * 60));
    }

    #[test]
    fn off_loopback_needs_tls() {
        let text = format!("listen = \"0.0.0.0:8091\"\n{}", base());
        let err = parse(&text, Path::new("/etc")).expect_err("no tls");
        assert!(format!("{err:#}").contains("tls_cert"), "{err:#}");
        let text = format!(
            "listen = \"0.0.0.0:8091\"\ntls_cert = \"c.pem\"\ntls_key = \"k.pem\"\n{}",
            base()
        );
        let (serve, app) = parse(&text, Path::new("/etc/ircu3-admin")).expect("tls");
        assert_eq!(
            serve.tls,
            Some((
                PathBuf::from("/etc/ircu3-admin/c.pem"),
                PathBuf::from("/etc/ircu3-admin/k.pem")
            ))
        );
        assert!(app.tls);
        let text = format!("tls_cert = \"c.pem\"\n{}", base());
        assert!(parse(&text, Path::new("/")).is_err());
    }

    #[test]
    fn no_users_only_on_loopback_and_read_only() {
        let hub = "hub_url = \"http://127.0.0.1:8080\"\n";
        let err = parse(hub, Path::new("/")).expect_err("not read-only");
        assert!(format!("{err:#}").contains("read_only"), "{err:#}");
        let (_, app) =
            parse(&format!("read_only = true\n{hub}"), Path::new("/")).expect("read-only");
        assert!(app.users.is_empty() && app.read_only);
        let text = format!(
            "listen = \"10.0.0.1:8091\"\ntls_cert = \"c\"\ntls_key = \"k\"\nread_only = true\n{hub}"
        );
        let err = parse(&text, Path::new("/")).expect_err("off loopback");
        assert!(format!("{err:#}").contains("loopback"), "{err:#}");
    }

    #[test]
    fn hub_url_must_be_local_unless_allowed() {
        assert_eq!(
            check_hub_url("https://[::1]:8080/", false).expect("v6"),
            "https://[::1]:8080"
        );
        assert!(check_hub_url("http://localhost:8080", false).is_ok());
        for bad in [
            "ftp://127.0.0.1:1",
            "http://127.0.0.1:8080/summary",
            "http://10.0.0.2:8080",
        ] {
            assert!(check_hub_url(bad, false).is_err(), "{bad}");
        }
        assert!(check_hub_url("http://10.0.0.2:8080", true).is_ok());
        // The hub's admin API refuses host names: even allowed, a remote hub is reached by IP.
        assert!(check_hub_url("http://hub1.example.net:8080", true).is_err());
    }

    #[test]
    fn users_are_checked() {
        let dup = format!(
            "{}[[user]]\nname = \"Alice\"\npassword = \"{PHC}\"\nrole = \"viewer\"\n",
            base()
        );
        let err = parse(&dup, Path::new("/")).expect_err("twice");
        assert!(format!("{err:#}").contains("twice"), "{err:#}");
        let bad = base().replace(PHC, "secret");
        let err = parse(&bad, Path::new("/")).expect_err("plain password");
        assert!(format!("{err:#}").contains("PHC"), "{err:#}");
        let role = base().replace("\"admin\"", "\"root\"");
        assert!(parse(&role, Path::new("/")).is_err());
        let name = base().replace("\"alice\"", "\"a b\"");
        assert!(parse(&name, Path::new("/")).is_err());
    }

    #[test]
    fn unknown_keys_and_idle_bounds() {
        assert!(parse(&format!("colour = \"red\"\n{}", base()), Path::new("/")).is_err());
        assert!(
            parse(
                &format!("session_idle_minutes = 0\n{}", base()),
                Path::new("/")
            )
            .is_err()
        );
        assert!(
            parse(
                &format!("session_idle_minutes = 721\n{}", base()),
                Path::new("/")
            )
            .is_err()
        );
        let (_, app) = parse(
            &format!("session_idle_minutes = 5\n{}", base()),
            Path::new("/"),
        )
        .expect("valid");
        assert_eq!(app.session_idle, Duration::from_secs(300));
    }

    /// `examples/admin.toml` loads once its placeholders are filled in, and sets what it says.
    #[cfg(unix)]
    #[test]
    fn the_example_loads() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ircu3-admin-example-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let token = dir.join("hub.token");
        std::fs::write(&token, "example-token\n").expect("write");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let text = include_str!("../../../examples/admin.toml")
            .replace("/etc/ircu3-admin/hub.token", &token.display().to_string())
            .replace("<argon2id hash from ircu3-admin hash-password>", PHC);
        let (serve, app) = parse(&text, Path::new("/etc/ircu3-admin")).expect("example");
        assert_eq!(serve.listen.to_string(), "127.0.0.1:8091");
        assert_eq!(app.hub_url, "http://127.0.0.1:8080");
        assert_eq!(app.hub_token.as_deref(), Some("example-token"));
        assert_eq!(
            app.users
                .iter()
                .map(|u| (u.name.as_str(), u.role))
                .collect::<Vec<_>>(),
            [("alice", Role::Admin), ("bob", Role::Viewer)]
        );
        assert_eq!(
            app.audit_log.as_deref(),
            Some(Path::new("/var/lib/ircu3-admin/audit.jsonl"))
        );
        assert!(!app.read_only && app.network_admin_key.is_none());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn token_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ircu3-admin-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let token = dir.join("hub.token");
        std::fs::write(&token, "s3cret-token\n").expect("write");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let text = format!("hub_token_file = \"hub.token\"\n{}", base());
        let err = parse(&text, &dir).expect_err("loose mode");
        assert!(format!("{err:#}").contains("chmod 600"), "{err:#}");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let (_, app) = parse(&text, &dir).expect("private");
        assert_eq!(app.hub_token.as_deref(), Some("s3cret-token"));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
