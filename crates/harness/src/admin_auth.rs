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

/// How long an admin client keeps an idle keep-alive connection for reuse. ircd's admin API closes a connection
/// idle for 10 s (its header read timeout); its close reaches the client one network delay later. A request sent on
/// the connection in that window fails ("connection closed before message completed"), and under a netem delay of
/// hundreds of milliseconds the window is wide enough to hit. Discarding connections idle for half that long keeps
/// every reuse clear of the server's close for any delay below 5 s.
pub const ADMIN_POOL_IDLE: std::time::Duration = std::time::Duration::from_secs(5);

/// `builder` sending `Authorization: Bearer <admin_token()>` with every request, reusing a connection only while it
/// has been idle for less than [`ADMIN_POOL_IDLE`].
pub fn admin_client(builder: reqwest::ClientBuilder) -> anyhow::Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", admin_token()))
        .context("admin token")?;
    value.set_sensitive(true);
    headers.insert(reqwest::header::AUTHORIZATION, value);
    builder
        .default_headers(headers)
        .pool_idle_timeout(ADMIN_POOL_IDLE)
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

    /// A keep-alive HTTP server that, like ircd's admin API seen across a slow network, gives up on a connection
    /// idle for `idle_close` but lets its client see the close only `close_seen_after` later: a request arriving
    /// in between is dropped unanswered. Returns its address and the number of connections it accepted.
    async fn slow_closing_server(
        idle_close: std::time::Duration,
        close_seen_after: std::time::Duration,
    ) -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let mut chunk = [0u8; 1024];
                        match tokio::time::timeout(idle_close, tcp.read(&mut chunk)).await {
                            Ok(Ok(0) | Err(_)) => return,
                            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                            Err(_) => {
                                // Closed here; the client learns of it later. A request in between gets nothing.
                                let _ =
                                    tokio::time::timeout(close_seen_after, tcp.readable()).await;
                                return;
                            }
                        }
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            buf.clear();
                            let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                            if tcp.write_all(reply).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    /// A connection idle for longer than `ADMIN_POOL_IDLE` is not reused: the request goes out on a new connection
    /// rather than on one the server may already have closed.
    #[tokio::test]
    async fn an_admin_client_does_not_reuse_a_connection_the_server_may_have_closed() {
        use std::time::Duration;
        let idle_close = ADMIN_POOL_IDLE + Duration::from_millis(300);
        let (addr, accepted) = slow_closing_server(idle_close, Duration::from_secs(2)).await;
        let http = admin_client(reqwest::Client::builder()).expect("client");
        let url = format!("http://{addr}/upgrade/status");
        http.get(&url)
            .send()
            .await
            .expect("first request")
            .error_for_status()
            .expect("first status");
        // Past the server's close, which the client has not seen yet.
        tokio::time::sleep(idle_close + Duration::from_millis(300)).await;
        let second = http.get(&url).send().await;
        assert!(second.is_ok(), "{second:?}");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn unit_tests_get_a_valid_fixed_token() {
        assert!(valid(&admin_token()));
        assert_eq!(admin_token(), admin_token());
    }
}
