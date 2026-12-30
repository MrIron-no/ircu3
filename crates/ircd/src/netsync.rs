//! `ircd network pull`, `ircd network push` and `ircd network edit`: the network config the running network serves
//! is the source of truth. `pull` writes it as `network.toml` with a base file recording which config it is; `push`
//! signs the file against that base and posts it with `If-Match`, so a config changed on the network in the
//! meantime is refused (`412`) instead of silently undone; `edit` does both around an editor session. After a post
//! the chain is read back to name the outcome: applied, applied over a change posted at another member at the same
//! moment, or overtaken by it.
//!
//! The admin API is plain HTTP on loopback or a private network (`admin_listen`); `--ssh HOST` reaches one through
//! an SSH tunnel. The admin token is sent, never printed.

use std::fmt;
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use ircu3_core::netconfig::{ChainEntry, EntryId, NetConfig};
use ircu3_host::netadmin::{self, DiffSide, RunningConfig, SignedConfig};
use ircu3_host::{netdiff, netverify, upgrade_cli};

/// Default `--key` (`IRCU3_ADMIN_KEY`).
pub const DEFAULT_KEY: &str = "./admin.key";
/// Default `--url` (`IRCU3_ADMIN_URL`).
pub const DEFAULT_URL: &str = "http://127.0.0.1:8080";
/// Default `--out`.
pub const DEFAULT_OUT: &str = "./netconfig-history";
/// Default `network.toml` of `pull` and `push`.
pub const DEFAULT_FILE: &str = "./network.toml";
/// Default `--base`.
pub const DEFAULT_BASE: &str = "./network.base.json";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A `POST /network-config` waits for the mesh's acks (`ack_timeout_ms` + 500 ms) before it answers.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the outcome of a post is looked for in the chain, in one-second polls.
const OUTCOME_POLLS: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sub {
    Pull,
    Push,
    Edit,
}

impl Sub {
    fn name(self) -> &'static str {
        match self {
            Sub::Pull => "pull",
            Sub::Push => "push",
            Sub::Edit => "edit",
        }
    }
}

/// The options of `ircd network pull|push|edit`. The token itself is read when the command runs, from
/// `token_file` or `IRCU3_ADMIN_TOKEN`, so it never sits in a value that may be printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncArgs {
    pub sub: Sub,
    /// The network admin's secret key (`--key`, `IRCU3_ADMIN_KEY`).
    pub key: PathBuf,
    /// A member's admin API (`--url`, `IRCU3_ADMIN_URL`).
    pub url: String,
    /// The file holding the admin token (`--token-file`, `IRCU3_ADMIN_TOKEN_FILE`).
    pub token_file: Option<PathBuf>,
    /// Reach the admin API through an SSH tunnel to this host (`--ssh`).
    pub ssh: Option<String>,
    /// An explicit base file (`--base`); `None` uses [`DEFAULT_BASE`] when it exists.
    pub base: Option<PathBuf>,
    /// `--no-base`: post without a precondition from a base file.
    pub no_base: bool,
    /// `--copy DEST`: scp destinations for the file once it is accepted.
    pub copy: Vec<String>,
    /// `--out DIR`: signed files, fetched configs and replaced files.
    pub out: PathBuf,
    /// `--fetch`: sign against the running config fetched from the member.
    pub fetch: bool,
    pub dry_run: bool,
    pub yes: bool,
    /// The `network.toml` (`pull` and `push`; unused by `edit`).
    pub file: PathBuf,
}

/// Parses the arguments after `ircd network <sub>`. `env` looks up an environment variable (an empty value counts
/// as unset).
pub fn parse(
    sub: Sub,
    args: &[String],
    env: impl Fn(&str) -> Option<String>,
) -> Result<SyncArgs, String> {
    let env = |name: &str| env(name).filter(|v| !v.is_empty());
    let mut a = SyncArgs {
        sub,
        key: PathBuf::from(env("IRCU3_ADMIN_KEY").unwrap_or_else(|| DEFAULT_KEY.into())),
        url: env("IRCU3_ADMIN_URL").unwrap_or_else(|| DEFAULT_URL.into()),
        token_file: env("IRCU3_ADMIN_TOKEN_FILE").map(PathBuf::from),
        ssh: None,
        base: None,
        no_base: false,
        copy: Vec::new(),
        out: PathBuf::from(DEFAULT_OUT),
        fetch: false,
        dry_run: false,
        yes: false,
        file: PathBuf::from(DEFAULT_FILE),
    };
    let mut file = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let opt = arg.as_str();
        let allowed = match opt {
            "--url" | "--token-file" | "--ssh" | "--out" => true,
            "--base" => sub != Sub::Edit,
            "--no-base" | "--fetch" => sub == Sub::Push,
            "--key" | "--copy" | "--dry-run" | "--yes" | "-y" => sub != Sub::Pull,
            _ if opt.starts_with('-') => return Err(format!("unknown argument {opt:?}")),
            _ => {
                if sub == Sub::Edit {
                    return Err(format!(
                        "unknown argument {opt:?}: network edit edits the running config, not a file"
                    ));
                }
                if file.is_some() {
                    return Err("one network.toml only".into());
                }
                file = Some(PathBuf::from(opt));
                continue;
            }
        };
        if !allowed {
            return Err(format!("{opt} is not an option of network {}", sub.name()));
        }
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{opt} needs a value"))
        };
        match opt {
            "--url" => a.url = value()?,
            "--token-file" => a.token_file = Some(PathBuf::from(value()?)),
            "--ssh" => a.ssh = Some(value()?),
            "--out" => a.out = PathBuf::from(value()?),
            "--base" => a.base = Some(PathBuf::from(value()?)),
            "--key" => a.key = PathBuf::from(value()?),
            "--copy" => a.copy.push(value()?),
            "--no-base" => a.no_base = true,
            "--fetch" => a.fetch = true,
            "--dry-run" => a.dry_run = true,
            _ => a.yes = true,
        }
    }
    if let Some(file) = file {
        a.file = file;
    }
    parse_url(&a.url).map_err(|e| format!("--url {:?}: {e}", a.url))?;
    Ok(a)
}

/// Runs `ircd network pull|push|edit`.
pub fn run(args: &SyncArgs) -> anyhow::Result<()> {
    match args.sub {
        Sub::Pull => pull(args),
        Sub::Push => push(args),
        Sub::Edit => edit(args),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The admin API

/// Where an `http://` URL points: the host and port to connect to, the `Host` header and a path prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
    /// `host[:port]` as given, for the `Host` header (which the admin API wants to be an IP address or localhost).
    authority: String,
    /// The URL's path without a trailing `/`, put before every request path.
    prefix: String,
}

fn parse_url(url: &str) -> Result<Target, String> {
    let rest = match url.split_once("://") {
        Some(("http", rest)) => rest,
        Some(("https", _)) => {
            return Err(
                "https is not supported: the admin API speaks plain HTTP (reach it over --ssh or a private network)"
                    .into(),
            );
        }
        _ => return Err("expected http://host[:port]".into()),
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if authority.is_empty() || authority.contains(['@', '?', '#']) || path.contains(['?', '#']) {
        return Err("expected http://host[:port]".into());
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or("unclosed [ in the host")?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| format!("bad port {p:?}"))?,
        None => 80,
    };
    if host.is_empty() {
        return Err("no host".into());
    }
    Ok(Target {
        host: host.to_owned(),
        port,
        authority: authority.to_owned(),
        prefix: path.trim_end_matches('/').to_owned(),
    })
}

/// The admin token. `Debug` does not show it.
struct Token(String);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// The admin token from `--token-file` (whitespace removed) or else `IRCU3_ADMIN_TOKEN`; none without either.
fn read_token(token_file: Option<&Path>) -> anyhow::Result<Option<Token>> {
    let token = match token_file {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("{}: cannot read the admin token", path.display()))?;
            let token: String = text.split_whitespace().collect();
            if token.is_empty() {
                bail!("{}: the admin token file is empty", path.display());
            }
            token
        }
        None => match std::env::var("IRCU3_ADMIN_TOKEN") {
            Ok(t) if !t.is_empty() => t,
            _ => return Ok(None),
        },
    };
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("the admin token holds characters other than printable ASCII");
    }
    Ok(Some(Token(token)))
}

/// An SSH tunnel to a member's admin API; closed on drop.
struct Tunnel(Child);

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A free local port forwarded through `ssh_host` to `target` as seen from there; the target to use instead.
fn tunnel(ssh_host: &str, target: &Target) -> anyhow::Result<(Tunnel, Target)> {
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .context("finding a free local port for the SSH tunnel")?
        .port();
    let remote = if target.host.contains(':') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let child = Command::new("ssh")
        .args(["-N", "-o", "ExitOnForwardFailure=yes", "-L"])
        .arg(format!("127.0.0.1:{port}:{remote}"))
        .arg(ssh_host)
        .stdin(Stdio::null())
        .spawn()
        .context("cannot run ssh")?;
    let mut tunnel = Tunnel(child);
    let local = SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..100 {
        if TcpStream::connect_timeout(&local, Duration::from_millis(200)).is_ok() {
            let target = Target {
                host: "127.0.0.1".into(),
                port,
                authority: local.to_string(),
                prefix: target.prefix.clone(),
            };
            return Ok((tunnel, target));
        }
        if tunnel.0.try_wait()?.is_some() {
            bail!("the SSH tunnel to {ssh_host} failed");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("the SSH tunnel to {ssh_host} did not come up")
}

/// A member's admin API, possibly through a tunnel.
struct Api {
    target: Target,
    /// What `--url` said, for messages.
    url: String,
    token: Option<Token>,
    _tunnel: Option<Tunnel>,
}

/// What `GET /network-config` found.
enum Running {
    /// The running config, and the answer as received (what a base file holds).
    Config(Box<RunningConfig>, String),
    /// No config has been signed yet.
    None,
    /// A member older than `GET /network-config`.
    Old,
}

const BAD_TOKEN: &str = "the admin token is missing or wrong (--token-file, or IRCU3_ADMIN_TOKEN)";

impl Api {
    fn open(args: &SyncArgs) -> anyhow::Result<Api> {
        let token = read_token(args.token_file.as_deref())?;
        let target = parse_url(&args.url).map_err(|e| anyhow!("--url {:?}: {e}", args.url))?;
        let (tunnel, target) = match &args.ssh {
            Some(host) => {
                let (t, target) = tunnel(host, &target)?;
                (Some(t), target)
            }
            None => (None, target),
        };
        Ok(Api {
            target,
            url: args.url.clone(),
            token,
            _tunnel: tunnel,
        })
    }

    /// One request: the status code and the body.
    fn call(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Option<&str>,
    ) -> anyhow::Result<(u16, String)> {
        let unreachable = || format!("cannot reach the member's admin API at {}", self.url);
        let addrs: Vec<SocketAddr> = (self.target.host.as_str(), self.target.port)
            .to_socket_addrs()
            .with_context(unreachable)?
            .collect();
        let mut stream = None;
        let mut last = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let mut s = match (stream, last) {
            (Some(s), _) => s,
            (None, Some(e)) => return Err(e).with_context(unreachable),
            (None, None) => bail!("{}: no address", unreachable()),
        };
        s.set_read_timeout(Some(READ_TIMEOUT))?;
        s.set_write_timeout(Some(READ_TIMEOUT))?;
        let body = body.unwrap_or("");
        let mut req = format!(
            "{method} {}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.target.prefix, self.target.authority
        );
        if method == "POST" {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        if let Some(t) = &self.token {
            req.push_str(&format!("Authorization: Bearer {}\r\n", t.0));
        }
        for (name, value) in headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).with_context(unreachable)?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).with_context(unreachable)?;
        upgrade_cli::parse_response(&resp).with_context(unreachable)
    }

    /// `GET /network-config`.
    fn running(&self) -> anyhow::Result<Running> {
        let (code, body) = self.call("GET", "/network-config", &[], None)?;
        match code {
            200 => {
                let running: RunningConfig = serde_json::from_str(&body)
                    .context("GET /network-config: not a running network config")?;
                Ok(Running::Config(Box::new(running), body))
            }
            401 => bail!(BAD_TOKEN),
            404 if body.contains("no signed network config") => Ok(Running::None),
            404 | 405 => Ok(Running::Old),
            _ => bail!("GET /network-config answered HTTP {code}: {}", body.trim()),
        }
    }

    /// `GET /network-config`, which must hold a config.
    fn running_config(&self) -> anyhow::Result<(RunningConfig, String)> {
        match self.running()? {
            Running::Config(running, raw) => Ok((*running, raw)),
            Running::None => bail!(
                "the network has no signed config yet: write network.toml by hand and push it (ircd network push --fetch)"
            ),
            Running::Old => bail!(
                "the member is older than GET /network-config: use ircd network export on its /network-chain"
            ),
        }
    }

    /// `GET /network-chain`: the answer as received.
    fn chain_text(&self) -> anyhow::Result<String> {
        let (code, body) = self.call("GET", "/network-chain", &[], None)?;
        match code {
            200 => Ok(body),
            401 => bail!(BAD_TOKEN),
            _ => bail!("GET /network-chain answered HTTP {code}: {}", body.trim()),
        }
    }

    fn chain(&self) -> anyhow::Result<Vec<ChainEntry>> {
        netverify::parse_chain(self.chain_text()?.as_bytes())
    }

    /// `POST /network-config` of `signed` with `precondition`.
    fn post(&self, signed: &str, precondition: &Precondition) -> anyhow::Result<(u16, String)> {
        let headers = match precondition {
            Precondition::Head(head) => vec![("If-Match", format!("\"{}\"", hex::encode(head.0)))],
            Precondition::NoConfig => vec![("If-None-Match", "*".to_string())],
            Precondition::None => Vec::new(),
        };
        self.call("POST", "/network-config", &headers, Some(signed))
    }
}

/// The precondition of a post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Precondition {
    /// `If-Match`: the chain head the config was edited from.
    Head(EntryId),
    /// `If-None-Match: *`: the network's first config.
    NoConfig,
    None,
}

/// A refusal of `POST /network-config` (anything but `200`/`202` accepted, and `412`) in words, with a hint.
fn explain_refusal(code: u16, body: &str, url: &str) -> String {
    let j: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let reason = j["error"].as_str().map_or_else(
        || {
            let b = body.trim();
            if b.is_empty() { "no answer" } else { b }.to_owned()
        },
        str::to_owned,
    );
    let hints: [(&str, String); 7] = [
        (
            "not newer",
            "the version (the signing time) is not newer than the one the network runs: this machine's clock is \
             behind. Fix the clock, or rerun with --fetch to sign against the running config."
                .into(),
        ),
        (
            "no majority",
            format!(
                "the member does not see a majority of the network's votes (are the hubs linked to each other?). \
                 Check with: curl -s {url}/summary"
            ),
        ),
        (
            "bad signature",
            "the signature does not verify: the key is not the network's admin key, or the file changed after \
             signing."
                .into(),
        ),
        (
            "admin key mismatch",
            "the network's first config must be signed with the key the members pin (network_admin_key in \
             node.toml)."
                .into(),
        ),
        (
            "no admin key configured",
            "the member has no network_admin_key in its node.toml, so it takes no signed config.".into(),
        ),
        (
            "not ready",
            "the member is still starting or joining; retry in a few seconds.".into(),
        ),
        (
            "excluded",
            "the member is excluded from the network; post to another member.".into(),
        ),
    ];
    match code {
        409 => {
            let hint = if reason.starts_with("halted") {
                Some("the member halted; see its log.".to_owned())
            } else {
                hints
                    .into_iter()
                    .find(|(k, _)| reason.starts_with(k))
                    .map(|(_, h)| h)
            };
            match hint {
                Some(h) => format!("refused: {reason}\n  {h}"),
                None => format!("refused: {reason}"),
            }
        }
        401 => format!("refused: {BAD_TOKEN}"),
        403 => format!("refused: {reason} (use an IP address or localhost in --url)"),
        400 => format!("refused: the member could not read the signed file: {reason}"),
        415 => format!("refused: {reason}"),
        503 => format!("the member is busy or stopped: {reason}; retry"),
        _ => format!("unexpected answer HTTP {code}: {reason}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The outcome of a post

/// What became of a posted config, read from the chain afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// In the chain on top of the expected head (or no head was expected).
    Applied,
    /// In the chain, but on top of another entry than the expected head: a config posted at another member at the
    /// same moment, whose change this one replaced. Its version, and its config when it is a signed entry.
    Unseen {
        version: Option<u64>,
        config: Option<Box<NetConfig>>,
    },
    /// Not in the chain, and the head is as new: another config came first and this one was not applied.
    Overtaken { head_version: u64 },
    /// Not in the chain yet.
    Pending,
}

/// The outcome of the config signed `signature` at `version` from `chain`, posted against `expected`.
fn classify(
    chain: &[ChainEntry],
    expected: Option<EntryId>,
    signature: &[u8],
    version: u64,
) -> Outcome {
    let head_version = chain.iter().map(ChainEntry::version).max().unwrap_or(0);
    let ours = chain.iter().find_map(|e| match e {
        ChainEntry::Signed { parent, signed, .. }
            if signed.signature == signature && signed.config.version == version =>
        {
            Some(*parent)
        }
        _ => None,
    });
    let Some(parent) = ours else {
        return if head_version >= version {
            Outcome::Overtaken { head_version }
        } else {
            Outcome::Pending
        };
    };
    match expected {
        None => Outcome::Applied,
        Some(head) if parent == Some(head) => Outcome::Applied,
        Some(_) => {
            let entry = parent.and_then(|p| chain.iter().find(|e| e.id() == p));
            Outcome::Unseen {
                version: entry.map(ChainEntry::version),
                config: entry
                    .and_then(ChainEntry::signed_config)
                    .map(|c| Box::new(c.clone())),
            }
        }
    }
}

/// How a post went.
enum Posted {
    /// `412`: the network's config is no longer the one the post expected; nothing changed.
    Stale,
    /// Accepted, and what the chain says of it.
    Accepted(Outcome),
}

/// Posts `signed` (also kept as `signed_path`) with `precondition`, then reads the chain until it names the outcome.
fn post_and_check(
    api: &Api,
    signed: &SignedConfig,
    signed_path: &Path,
    precondition: Precondition,
) -> anyhow::Result<Posted> {
    let text = serde_json::to_string(signed)?;
    println!("posting to {} ...", api.url);
    let (code, body) = api.post(&text, &precondition)?;
    let accepted = serde_json::from_str::<serde_json::Value>(&body)
        .is_ok_and(|j| j["accepted"] == serde_json::Value::Bool(true));
    match code {
        412 => return Ok(Posted::Stale),
        200 if accepted => println!("accepted and confirmed by the network"),
        202 if accepted => println!(
            "accepted; the member got no confirmation in time, but the change stands and spreads as the hubs ack it"
        ),
        _ => bail!(
            "{}\nnothing changed; the signed file is kept as {}",
            explain_refusal(code, &body, &api.url),
            signed_path.display()
        ),
    }
    let expected = match precondition {
        Precondition::Head(head) => Some(head),
        Precondition::NoConfig | Precondition::None => None,
    };
    let signature = signed.signature_bytes()?;
    let mut outcome = Outcome::Pending;
    for poll in 0..OUTCOME_POLLS {
        if poll > 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
        // The chain may not be served for a moment (the member busy): poll on.
        if let Ok(chain) = api.chain() {
            outcome = classify(&chain, expected, &signature, signed.config.version);
            if outcome != Outcome::Pending {
                break;
            }
        }
    }
    Ok(Posted::Accepted(outcome))
}

// ---------------------------------------------------------------------------------------------------------------
// Files and terminal

/// `YYYYmmddTHHMMSSZ` for Unix milliseconds `ms`, as `date -u +%Y%m%dT%H%M%SZ` prints it.
fn stamp_at(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The history directory `--out`, where files are kept under a common time stamp.
struct History {
    dir: PathBuf,
    stamp: String,
}

impl History {
    fn new(dir: &Path) -> anyhow::Result<History> {
        Ok(History {
            dir: dir.to_path_buf(),
            stamp: stamp_at(netadmin::unix_millis()?),
        })
    }

    /// Writes `bytes` as `<prefix>-<stamp>.<ext>` in the directory (created when missing); the path.
    fn keep(&self, prefix: &str, ext: &str, bytes: &[u8]) -> anyhow::Result<PathBuf> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("{}: cannot create", self.dir.display()))?;
        let path = self.dir.join(format!("{prefix}-{}.{ext}", self.stamp));
        std::fs::write(&path, bytes)
            .with_context(|| format!("{}: cannot write", path.display()))?;
        Ok(path)
    }
}

/// Asks `question` on the terminal; true for y or yes. End of input counts as no.
fn confirm(question: &str) -> bool {
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    if std::io::stdin().lock().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(answer.trim(), "y" | "Y" | "yes")
}

/// The diff from `old` to `new` as `ircd network diff` prints it, each line indented by `indent`.
fn render_diff(old: &DiffSide, new: &DiffSide, indent: &str) -> anyhow::Result<String> {
    let diff = netadmin::diff_sides(old, new)?;
    Ok(netdiff::render(&diff)
        .lines()
        .map(|l| format!("{indent}{l}\n"))
        .collect())
}

fn config_side(config: &NetConfig) -> DiffSide {
    DiffSide::Config(Box::new(config.clone()))
}

fn toml_side(path: &Path) -> anyhow::Result<DiffSide> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("{}: cannot read", path.display()))?;
    Ok(DiffSide::Toml {
        path: path.to_path_buf(),
        text,
    })
}

/// Prints the diff, or why there is none; never fails the command.
fn print_diff(old: &DiffSide, new: &DiffSide) {
    match render_diff(old, new, "") {
        Ok(text) => print!("{text}"),
        Err(e) => println!("(no diff: {e:#})"),
    }
}

/// Signs the `network.toml` at `file` as the next config above `current` (by version), with `secret`.
fn sign_above(
    file: &Path,
    current: Option<&NetConfig>,
    secret: &[u8; 32],
) -> anyhow::Result<SignedConfig> {
    let version =
        netadmin::signing_version(netadmin::unix_millis()?, None, current.map(|c| c.version))?;
    netadmin::sign_file(file, version, secret)
}

/// Copies `file` to each `--copy` destination with scp; a failure is a warning.
fn copy_out(file: &Path, dests: &[String]) {
    for dest in dests {
        println!("copying {} to {dest}", file.display());
        let ok = Command::new("scp")
            .arg("-q")
            .arg(file)
            .arg(dest)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            eprintln!("warning: copying to {dest} failed");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// pull

fn pull(args: &SyncArgs) -> anyhow::Result<()> {
    let api = Api::open(args)?;
    let history = History::new(&args.out)?;
    let base_file = args.base.clone().unwrap_or_else(|| DEFAULT_BASE.into());
    let (running, raw) = api.running_config()?;
    let text = netadmin::to_network_toml(&running.config)?;
    if let Ok(old) = std::fs::read(&args.file)
        && old != text.as_bytes()
    {
        let kept = history.keep("network", "toml", &old)?;
        println!(
            "kept the previous {} as {}",
            args.file.display(),
            kept.display()
        );
    }
    std::fs::write(&args.file, &text)
        .with_context(|| format!("{}: cannot write", args.file.display()))?;
    std::fs::write(&base_file, &raw)
        .with_context(|| format!("{}: cannot write", base_file.display()))?;
    println!(
        "pulled version {} (head {}): wrote {} and {}",
        running.version,
        hex::encode(running.head.0),
        args.file.display(),
        base_file.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// push

/// After a stale post: the running config, what changed on the network since the base, and the file against it.
fn show_stale(api: &Api, base: Option<&NetConfig>, base_file: &Path, file: &Path, out: &Path) {
    let Ok(Running::Config(now, _)) = api.running() else {
        return;
    };
    println!(
        "the network's config is now version {} (head {})",
        now.version,
        hex::encode(now.head.0)
    );
    if let Some(base) = base {
        println!("--- changed on the network since {}:", base_file.display());
        print_diff(&config_side(base), &config_side(&now.config));
    }
    println!("--- {} against the running config:", file.display());
    match toml_side(file) {
        Ok(side) => print_diff(&config_side(&now.config), &side),
        Err(e) => println!("(no diff: {e:#})"),
    }
    println!(
        "your config is not in force. Pull the running config (ircd network pull, which keeps your file in {}),",
        out.display()
    );
    println!("redo your edit on it and push again.");
}

fn push(args: &SyncArgs) -> anyhow::Result<()> {
    std::fs::metadata(&args.file)
        .with_context(|| format!("cannot read {}", args.file.display()))?;
    let secret = netadmin::read_secret(&args.key)
        .with_context(|| format!("the admin key {} (--key)", args.key.display()))?;
    let use_base = !args.no_base;
    let base_file = args.base.clone().unwrap_or_else(|| DEFAULT_BASE.into());
    if use_base && let Some(explicit) = &args.base {
        std::fs::metadata(explicit)
            .with_context(|| format!("cannot read {} (--base)", explicit.display()))?;
    }
    let api = Api::open(args)?;
    let history = History::new(&args.out)?;

    // The base: what the file was edited from (If-Match), and a config to sign the new version above.
    let mut base: Option<NetConfig> = None;
    let mut base_head: Option<EntryId> = None;
    let mut base_none = false;
    let mut current: Option<NetConfig> = None;
    if use_base && let Ok(bytes) = std::fs::read(&base_file) {
        let doc = netadmin::config_from_json(&bytes)
            .ok()
            .filter(|d| d.head.is_some())
            .ok_or_else(|| {
                anyhow!(
                    "{} is not a running config (ircd network pull writes it)",
                    base_file.display()
                )
            })?;
        println!(
            "base: version {} from {}",
            doc.config.version,
            base_file.display()
        );
        base_head = doc.head;
        base = Some(doc.config.clone());
        current = Some(doc.config);
    }
    if args.fetch {
        println!("fetching the running config from the member ...");
        match api.running()? {
            Running::Config(running, raw) => {
                history.keep("running", "json", raw.as_bytes())?;
                if let Some(expected) = base_head
                    && expected != running.head
                {
                    eprintln!(
                        "the network's config changed since {} was pulled",
                        base_file.display()
                    );
                    show_stale(&api, base.as_ref(), &base_file, &args.file, &args.out);
                    bail!("nothing posted");
                }
                if base_head.is_none() && use_base {
                    base_head = Some(running.head);
                }
                current = Some(running.config);
            }
            Running::None => base_none = base_head.is_none() && use_base,
            Running::Old => {
                eprintln!(
                    "warning: the member has no GET /network-config (an older build); posting without a precondition"
                );
                base_head = None;
                let chain = api.chain_text()?;
                history.keep("chain", "json", chain.as_bytes())?;
                current = Some(netadmin::config_from_json(chain.as_bytes())?.config);
            }
        }
    }

    let signed = sign_above(&args.file, current.as_ref(), &secret)?;
    let signed_path = history.keep(
        "signed",
        "json",
        format!("{}\n", serde_json::to_string_pretty(&signed)?).as_bytes(),
    )?;
    println!(
        "signed {} -> {}",
        args.file.display(),
        signed_path.display()
    );
    if let Some(current) = &current {
        print!(
            "{}",
            render_diff(&config_side(current), &config_side(&signed.config), "  ")?
        );
    }
    if args.dry_run {
        println!("dry run: not posted");
        return Ok(());
    }
    if !args.yes && !confirm("post it to the network now?") {
        bail!("not posted");
    }
    let precondition = match (base_head, base_none) {
        (Some(head), _) => Precondition::Head(head),
        (None, true) => Precondition::NoConfig,
        (None, false) => {
            println!(
                "no base config: posting without checking that the network's config is unchanged"
            );
            Precondition::None
        }
    };
    let shown_base = base.as_ref().filter(|_| use_base);
    let outcome = match post_and_check(&api, &signed, &signed_path, precondition)? {
        Posted::Stale => {
            println!(
                "refused: the network's config changed since the one {} was edited from (HTTP 412)",
                args.file.display()
            );
            show_stale(&api, shown_base, &base_file, &args.file, &args.out);
            bail!(
                "nothing changed; the signed file is kept as {}",
                signed_path.display()
            );
        }
        Posted::Accepted(outcome) => outcome,
    };
    let version = signed.config.version;
    // After an applied push the base file records the new running config.
    let update_base = || {
        if use_base
            && base_file.exists()
            && let Ok(Running::Config(now, raw)) = api.running()
            && std::fs::write(&base_file, raw).is_ok()
        {
            println!(
                "{} now records version {}",
                base_file.display(),
                now.version
            );
        }
    };
    let mut failed = None;
    match outcome {
        Outcome::Applied => {
            println!("applied: the member serves version {version}");
            if base_head.is_some() {
                update_base();
            }
        }
        Outcome::Unseen {
            version: theirs,
            config,
        } => {
            let theirs = theirs.map_or_else(|| "?".to_owned(), |v| v.to_string());
            eprintln!(
                "warning: applied over a change it had not seen: version {version} replaced version {theirs}, which \
                 was posted at another member at the same moment; that change is undone now"
            );
            if let (Some(config), Some(base)) = (config, shown_base) {
                eprintln!(
                    "--- the change that was undone ({} to version {theirs}):",
                    base_file.display()
                );
                if let Ok(text) = render_diff(&config_side(base), &config_side(&config), "") {
                    eprint!("{text}");
                }
            }
            eprintln!("make it again if it is still wanted: pull, edit, push");
            update_base();
            failed = Some(format!(
                "version {version} applied over version {theirs}, which it undid"
            ));
        }
        Outcome::Overtaken { head_version } => {
            eprintln!(
                "not applied: version {head_version}, posted at another member at the same moment, came first"
            );
            show_stale(&api, shown_base, &base_file, &args.file, &args.out);
            bail!("version {version} was not applied");
        }
        Outcome::Pending => eprintln!(
            "warning: the member does not serve version {version} yet (it may still be confirming)"
        ),
    }
    copy_out(&args.file, &args.copy);
    println!("done");
    match failed {
        Some(why) => Err(anyhow!(why)),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// edit

/// A private scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> anyhow::Result<Scratch> {
        let dir = std::env::temp_dir().join(format!(
            "ircd-network-edit-{}-{}",
            std::process::id(),
            netadmin::unix_millis()?
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&dir)
            .with_context(|| format!("{}: cannot create", dir.display()))?;
        Ok(Scratch(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `$VISUAL`, else `$EDITOR`, else `vi`; run by the shell, so it may carry arguments (`code --wait`).
fn editor() -> String {
    ["VISUAL", "EDITOR"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|e| !e.trim().is_empty()))
        .unwrap_or_else(|| "vi".into())
}

fn run_editor(file: &Path) -> anyhow::Result<()> {
    let editor = editor();
    let status = Command::new("sh")
        .arg("-c")
        .arg(format!("{editor} \"$1\""))
        .arg("sh")
        .arg(file)
        .status()
        .with_context(|| format!("cannot run the editor {editor:?}"))?;
    if !status.success() {
        bail!("the editor {editor:?} exited with {status}: nothing posted");
    }
    Ok(())
}

fn edit(args: &SyncArgs) -> anyhow::Result<()> {
    let secret = netadmin::read_secret(&args.key)
        .with_context(|| format!("the admin key {} (--key)", args.key.display()))?;
    let api = Api::open(args)?;
    let history = History::new(&args.out)?;
    let (mut running, _) = api.running_config()?;
    let scratch = Scratch::new()?;
    let file = scratch.0.join("network.toml");
    let original = netadmin::to_network_toml(&running.config)?;
    std::fs::write(&file, &original)
        .with_context(|| format!("{}: cannot write", file.display()))?;
    println!(
        "editing version {} (head {})",
        running.version,
        hex::encode(running.head.0)
    );
    // Keeps the edited file in the history directory when it is not posted, so the edit is not lost.
    let keep_edit = |why: &str| -> anyhow::Error {
        match std::fs::read(&file).map(|b| history.keep("edit", "toml", &b)) {
            Ok(Ok(kept)) => anyhow!("{why}; your edit is kept as {}", kept.display()),
            _ => anyhow!("{why}"),
        }
    };
    let mut first = true;
    loop {
        run_editor(&file)?;
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("{}: cannot read", file.display()))?;
        if first && text == original {
            println!("no change: nothing posted");
            return Ok(());
        }
        first = false;
        let checked = netadmin::diff_sides(
            &config_side(&running.config),
            &DiffSide::Toml {
                path: file.clone(),
                text,
            },
        )
        .and_then(|diff| Ok((diff, sign_above(&file, Some(&running.config), &secret)?)));
        let (diff, signed) = match checked {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{e:#}");
                if !args.yes && confirm("reopen the editor to fix it?") {
                    continue;
                }
                return Err(keep_edit("not posted"));
            }
        };
        if diff.is_empty() {
            println!("no changes against the running config: nothing posted");
            return Ok(());
        }
        print!("{}", netdiff::render(&diff));
        let signed_path = history.keep(
            "signed",
            "json",
            format!("{}\n", serde_json::to_string_pretty(&signed)?).as_bytes(),
        )?;
        println!(
            "signed version {} -> {}",
            signed.config.version,
            signed_path.display()
        );
        if args.dry_run {
            let kept = history.keep("edit", "toml", &std::fs::read(&file)?)?;
            println!(
                "dry run: not posted; your edit is kept as {}",
                kept.display()
            );
            return Ok(());
        }
        if !args.yes && !confirm("post it to the network now?") {
            return Err(keep_edit("not posted"));
        }
        let posted = post_and_check(
            &api,
            &signed,
            &signed_path,
            Precondition::Head(running.head),
        )
        .map_err(|e| keep_edit(&format!("{e:#}")))?;
        let version = signed.config.version;
        match posted {
            Posted::Stale => {
                println!(
                    "refused: the network's config changed while you edited (HTTP 412); nothing changed"
                );
                let (now, _) = api.running_config()?;
                println!(
                    "--- changed on the network since you started (version {} to {}):",
                    running.version, now.version
                );
                print_diff(&config_side(&running.config), &config_side(&now.config));
                println!(
                    "--- your file against the running config (a change made on the network shows here as undone):"
                );
                if let Ok(side) = toml_side(&file) {
                    print_diff(&config_side(&now.config), &side);
                }
                running = now;
                if !args.yes
                    && confirm(
                        "reopen the editor with your file, to redo your edit on the new running config?",
                    )
                {
                    continue;
                }
                return Err(keep_edit("not posted"));
            }
            Posted::Accepted(Outcome::Applied) => {
                println!("applied: the member serves version {version}");
            }
            Posted::Accepted(Outcome::Unseen {
                version: theirs,
                config,
            }) => {
                let theirs = theirs.map_or_else(|| "?".to_owned(), |v| v.to_string());
                eprintln!(
                    "warning: applied over a change it had not seen: version {version} replaced version {theirs}, \
                     which was posted at another member at the same moment; that change is undone now"
                );
                if let Some(config) = config {
                    eprintln!("--- the change that was undone:");
                    if let Ok(text) =
                        render_diff(&config_side(&running.config), &config_side(&config), "")
                    {
                        eprint!("{text}");
                    }
                }
                copy_out(&file, &args.copy);
                return Err(keep_edit(&format!(
                    "version {version} applied over version {theirs}, which it undid: make that change again if \
                     it is still wanted"
                )));
            }
            Posted::Accepted(Outcome::Overtaken { head_version }) => {
                eprintln!(
                    "not applied: version {head_version}, posted at another member at the same moment, came first"
                );
                return Err(keep_edit(&format!(
                    "version {version} was not applied: run ircd network edit again"
                )));
            }
            Posted::Accepted(Outcome::Pending) => eprintln!(
                "warning: the member does not serve version {version} yet (it may still be confirming)"
            ),
        }
        copy_out(&file, &args.copy);
        println!("done");
        return Ok(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn defaults(sub: Sub) -> SyncArgs {
        SyncArgs {
            sub,
            key: PathBuf::from(DEFAULT_KEY),
            url: DEFAULT_URL.into(),
            token_file: None,
            ssh: None,
            base: None,
            no_base: false,
            copy: Vec::new(),
            out: PathBuf::from(DEFAULT_OUT),
            fetch: false,
            dry_run: false,
            yes: false,
            file: PathBuf::from(DEFAULT_FILE),
        }
    }

    #[test]
    fn defaults_and_environment() {
        assert_eq!(parse(Sub::Push, &[], no_env), Ok(defaults(Sub::Push)));
        let env = |name: &str| match name {
            "IRCU3_ADMIN_KEY" => Some("/k".to_string()),
            "IRCU3_ADMIN_URL" => Some("http://10.0.0.1:9000".to_string()),
            "IRCU3_ADMIN_TOKEN_FILE" => Some("/t".to_string()),
            _ => None,
        };
        let a = parse(Sub::Push, &[], env).expect("parses");
        assert_eq!(a.key, PathBuf::from("/k"));
        assert_eq!(a.url, "http://10.0.0.1:9000");
        assert_eq!(a.token_file, Some(PathBuf::from("/t")));
        // Options win over the environment; an empty variable is unset.
        let a = parse(
            Sub::Push,
            &args(&["--key", "a.key", "--url", "http://127.0.0.1:1"]),
            env,
        )
        .expect("parses");
        assert_eq!(a.key, PathBuf::from("a.key"));
        assert_eq!(a.url, "http://127.0.0.1:1");
        let empty = |_: &str| Some(String::new());
        assert_eq!(parse(Sub::Push, &[], empty), Ok(defaults(Sub::Push)));
    }

    #[test]
    fn push_takes_the_options_of_netconfig_deploy() {
        let a = parse(
            Sub::Push,
            &args(&[
                "--key",
                "admin.key",
                "--url",
                "http://127.0.0.1:8081",
                "--token-file",
                "hub1.token",
                "--ssh",
                "hub1.example.net",
                "--base",
                "b.json",
                "--no-base",
                "--copy",
                "root@hub1:/etc/ircu3/network.toml",
                "--copy",
                "root@hub2:/etc/ircu3/network.toml",
                "--out",
                "hist",
                "--fetch",
                "--dry-run",
                "-y",
                "net.toml",
            ]),
            no_env,
        )
        .expect("parses");
        assert_eq!(
            a,
            SyncArgs {
                sub: Sub::Push,
                key: PathBuf::from("admin.key"),
                url: "http://127.0.0.1:8081".into(),
                token_file: Some(PathBuf::from("hub1.token")),
                ssh: Some("hub1.example.net".into()),
                base: Some(PathBuf::from("b.json")),
                no_base: true,
                copy: vec![
                    "root@hub1:/etc/ircu3/network.toml".into(),
                    "root@hub2:/etc/ircu3/network.toml".into()
                ],
                out: PathBuf::from("hist"),
                fetch: true,
                dry_run: true,
                yes: true,
                file: PathBuf::from("net.toml"),
            }
        );
        assert!(
            parse(Sub::Push, &args(&["--yes"]), no_env)
                .expect("parses")
                .yes
        );
    }

    #[test]
    fn pull_and_edit_take_their_options_only() {
        let a = parse(
            Sub::Pull,
            &args(&["--ssh", "h", "--base", "b.json", "n.toml"]),
            no_env,
        )
        .expect("parses");
        assert_eq!(a.ssh.as_deref(), Some("h"));
        assert_eq!(a.base, Some(PathBuf::from("b.json")));
        assert_eq!(a.file, PathBuf::from("n.toml"));
        let a = parse(
            Sub::Edit,
            &args(&["--key", "k", "--yes", "--copy", "d"]),
            no_env,
        )
        .expect("parses");
        assert!(a.yes);
        assert_eq!(a.copy, ["d"]);
        for (sub, bad, why) in [
            (Sub::Pull, vec!["--fetch"], "not an option of network pull"),
            (
                Sub::Pull,
                vec!["--key", "k"],
                "not an option of network pull",
            ),
            (Sub::Pull, vec!["--yes"], "not an option of network pull"),
            (
                Sub::Edit,
                vec!["--base", "b"],
                "not an option of network edit",
            ),
            (Sub::Edit, vec!["--fetch"], "not an option of network edit"),
            (Sub::Edit, vec!["n.toml"], "not a file"),
            (Sub::Push, vec!["a.toml", "b.toml"], "one network.toml only"),
            (Sub::Push, vec!["--frob"], "unknown argument"),
            (Sub::Push, vec!["--key"], "--key needs a value"),
            (Sub::Push, vec!["--copy"], "--copy needs a value"),
            (
                Sub::Pull,
                vec!["--url", "https://127.0.0.1"],
                "https is not supported",
            ),
            (
                Sub::Pull,
                vec!["--url", "127.0.0.1:8080"],
                "expected http://",
            ),
        ] {
            let e = parse(sub, &args(&bad), no_env).expect_err("bad");
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }

    #[test]
    fn urls() {
        let t = parse_url("http://127.0.0.1:8080").expect("ok");
        assert_eq!(
            t,
            Target {
                host: "127.0.0.1".into(),
                port: 8080,
                authority: "127.0.0.1:8080".into(),
                prefix: String::new(),
            }
        );
        let t = parse_url("http://[::1]:9/admin/").expect("ok");
        assert_eq!((t.host.as_str(), t.port), ("::1", 9));
        assert_eq!(t.authority, "[::1]:9");
        assert_eq!(t.prefix, "/admin");
        let t = parse_url("http://localhost").expect("ok");
        assert_eq!((t.host.as_str(), t.port), ("localhost", 80));
        for bad in [
            "http://",
            "http://:80",
            "http://h:0",
            "http://h:x",
            "http://u@h",
            "http://[::1",
            "ftp://h",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_is_not_shown() {
        assert_eq!(
            format!("{:?}", Token("secret-token".into())),
            "Token(<redacted>)"
        );
    }

    #[test]
    fn stamps_are_utc() {
        assert_eq!(stamp_at(0), "19700101T000000Z");
        assert_eq!(stamp_at(1_767_052_800_000 + 3_723_000), "20251230T010203Z");
        assert_eq!(stamp_at(951_782_400_000), "20000229T000000Z");
    }

    #[test]
    fn outcomes_are_read_from_the_chain() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../host/testdata/netchain/rich.json");
        let chain = netverify::parse_chain(&std::fs::read(path).expect("vector")).expect("chain");
        let (first, second) = (chain[0].id(), &chain[1]);
        let ChainEntry::Signed { signed, .. } = second else {
            panic!("a signed entry");
        };
        let (sig, version) = (signed.signature.clone(), signed.config.version);
        assert_eq!(
            classify(&chain, Some(first), &sig, version),
            Outcome::Applied
        );
        assert_eq!(classify(&chain, None, &sig, version), Outcome::Applied);
        // Expected to land on another head: it replaced the entry it was applied on, unseen.
        match classify(&chain, Some(second.id()), &sig, version) {
            Outcome::Unseen {
                version: Some(1),
                config: Some(c),
            } => assert_eq!(c.version, 1),
            other => panic!("{other:?}"),
        }
        // Not in the chain: overtaken when the head is as new, else still pending.
        let other = vec![0u8; 64];
        assert_eq!(
            classify(&chain, Some(first), &other, version),
            Outcome::Overtaken {
                head_version: version
            }
        );
        assert_eq!(
            classify(&chain, Some(first), &other, version + 1),
            Outcome::Pending
        );
    }

    #[test]
    fn refusals_are_explained() {
        let e = explain_refusal(409, r#"{"accepted":false,"error":"not newer"}"#, "u");
        assert!(e.starts_with("refused: not newer\n  "), "{e}");
        assert!(e.contains("--fetch"), "{e}");
        let e = explain_refusal(
            409,
            r#"{"accepted":false,"error":"no majority"}"#,
            "http://x",
        );
        assert!(e.contains("curl -s http://x/summary"), "{e}");
        assert_eq!(
            explain_refusal(401, "", "u"),
            format!("refused: {BAD_TOKEN}")
        );
        assert_eq!(
            explain_refusal(500, "", "u"),
            "unexpected answer HTTP 500: no answer"
        );
    }
}
