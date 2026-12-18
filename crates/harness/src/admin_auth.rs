//! The admin token of harness-started nodes. Their admin API listens on `0.0.0.0` inside the container (so Docker
//! can publish it), and ircd refuses a non-loopback `admin_listen` without `admin_token`: every node the harness
//! starts gets [`admin_token`], and every harness HTTP client sends it ([`admin_client`]).
//!
//! The token is [`ADMIN_TOKEN_ENV`] when set; otherwise one generated once and kept (mode 0600) in
//! `~/.config/ircu3/harness-admin-token`, so `irc-up`, `s2s-tap` and the dashboard, run separately, agree on it.
//! Without a home directory it is generated per process.

use std::path::PathBuf;
use std::sync::OnceLock;

use anyhow::Context;

/// Env var: the admin token harness-started nodes get and harness clients send (16 to 256 printable characters).
pub const ADMIN_TOKEN_ENV: &str = "IRCU3_HARNESS_ADMIN_TOKEN";
/// The file the generated token is kept in, under the home directory.
const TOKEN_FILE: &str = ".config/ircu3/harness-admin-token";

/// The admin token of harness-started nodes (see the module docs). Unit tests get a fixed one and touch no file.
pub fn admin_token() -> String {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN
        .get_or_init(|| {
            if cfg!(test) {
                return "harness-unit-test-admin-token".to_string();
            }
            if let Ok(t) = std::env::var(ADMIN_TOKEN_ENV)
                && valid(&t)
            {
                return t;
            }
            let home = std::env::var_os("HOME").map(PathBuf::from);
            match home.map(|h| kept_token(&h.join(TOKEN_FILE))) {
                Some(Ok(t)) => t,
                _ => generate(),
            }
        })
        .clone()
}

/// A token ircd accepts: 16 to 256 printable ASCII characters, no spaces.
fn valid(t: &str) -> bool {
    (16..=256).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_graphic())
}

/// 32 random bytes as hex.
fn generate() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random number generator");
    hex::encode(bytes)
}

/// The token kept at `path`, generated and written there (mode 0600) the first time.
fn kept_token(path: &std::path::Path) -> anyhow::Result<String> {
    if let Ok(text) = std::fs::read_to_string(path) {
        let t = text.trim();
        if valid(t) {
            return Ok(t.to_string());
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
    }
    let token = generate();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write as _;
    options
        .open(path)
        .and_then(|mut f| f.write_all(format!("{token}\n").as_bytes()))
        .with_context(|| path.display().to_string())?;
    Ok(token)
}

/// `builder` sending `Authorization: Bearer <admin_token()>` with every request.
pub fn admin_client(builder: reqwest::ClientBuilder) -> anyhow::Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", admin_token()))
        .context("admin token")?;
    value.set_sensitive(true);
    headers.insert(reqwest::header::AUTHORIZATION, value);
    builder
        .default_headers(headers)
        .build()
        .context("building HTTP client")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_is_kept_and_reused() {
        let dir = std::env::temp_dir().join(format!("harness-admin-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub/token");
        let first = kept_token(&path).expect("generate");
        assert!(valid(&first), "{first}");
        assert_eq!(kept_token(&path).expect("read"), first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn unit_tests_get_a_valid_fixed_token() {
        assert!(valid(&admin_token()));
        assert_eq!(admin_token(), admin_token());
    }
}
