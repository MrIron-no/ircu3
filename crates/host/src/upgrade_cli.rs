//! `ircd upgrade` and `ircu3-gateway upgrade`: asks a running server to replace its binary (`POST /upgrade` on the
//! admin API that its config file names) and polls `GET /upgrade/status` until the upgrade it started succeeded (the successor answers with the
//! same id) or failed (the old process answers, running on). Requests that fail while the processes change hands
//! are retried until the timeout.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use serde_json::json;

use crate::config::{self, AdminToken};
use crate::handover::upgrade::{UpgradeState, UpgradeStatus};
use crate::launch::Profile;

/// Default `--timeout`.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(200);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// `ircd upgrade …` and `ircu3-gateway upgrade …`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeArgs {
    pub config: PathBuf,
    pub allow_rules_downgrade: bool,
    pub timeout: Duration,
    /// Test-control builds: a fault for the successor to inject.
    pub fault: Option<String>,
}

pub fn parse(args: &[String]) -> Result<UpgradeArgs, String> {
    let mut config = None;
    let mut allow_rules_downgrade = false;
    let mut timeout = DEFAULT_TIMEOUT;
    let mut fault = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => config = Some(PathBuf::from(it.next().ok_or("--config needs a path")?)),
            "--allow-rules-downgrade" => allow_rules_downgrade = true,
            "--timeout" => {
                let v = it.next().ok_or("--timeout needs seconds")?;
                let secs =
                    v.parse::<u64>().ok().filter(|&s| s >= 1).ok_or_else(|| {
                        format!("--timeout {v:?} is not a number of seconds >= 1")
                    })?;
                timeout = Duration::from_secs(secs);
            }
            "--fault" if cfg!(feature = "test-control") => {
                fault = Some(it.next().ok_or("--fault needs a name")?.clone());
            }
            other => match other.strip_prefix("--config=") {
                Some(path) => config = Some(PathBuf::from(path)),
                None => return Err(format!("unknown argument {other:?}")),
            },
        }
    }
    Ok(UpgradeArgs {
        config: config.ok_or("upgrade needs --config <path> (the running server's config file)")?,
        allow_rules_downgrade,
        timeout,
        fault,
    })
}

/// Where to reach an admin API listening on `addr`: a wildcard address is reached over loopback.
pub fn admin_target(addr: SocketAddr) -> SocketAddr {
    let ip = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port())
}

/// Upgrades the server of `profile` that the config file `args.config` describes.
pub fn run(args: &UpgradeArgs, profile: Profile) -> anyhow::Result<()> {
    let cfg = config::load(&args.config, profile)?;
    let addr = cfg.admin_listen.ok_or_else(|| {
        anyhow!(
            "{} has no admin_listen: {} upgrade needs the admin API (or send the server SIGUSR2)",
            args.config.display(),
            profile.program()
        )
    })?;
    let api = Api {
        addr: admin_target(addr),
        token: cfg.admin_token,
    };
    let outcome = upgrade(&api, args)?;
    println!("{outcome}");
    Ok(())
}

/// The admin API.
pub struct Api {
    pub addr: SocketAddr,
    pub token: Option<AdminToken>,
}

impl Api {
    /// One request (HTTP/1.1, `Connection: close`): the status code and the body.
    fn call(&self, method: &str, path: &str, body: Option<&str>) -> anyhow::Result<(u16, String)> {
        let mut s = TcpStream::connect_timeout(&self.addr, IO_TIMEOUT)
            .with_context(|| format!("cannot connect to the admin API at {}", self.addr))?;
        s.set_read_timeout(Some(IO_TIMEOUT))?;
        s.set_write_timeout(Some(IO_TIMEOUT))?;
        let body = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            self.addr,
            body.len()
        );
        if let Some(t) = &self.token {
            req.push_str(&format!("Authorization: Bearer {}\r\n", t.0));
        }
        req.push_str("\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes())?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp)?;
        parse_response(&resp)
    }

    fn status(&self) -> anyhow::Result<UpgradeStatus> {
        let (code, body) = self.call("GET", "/upgrade/status", None)?;
        if code != 200 {
            bail!("GET /upgrade/status: HTTP {code}: {body}");
        }
        serde_json::from_str(&body).context("GET /upgrade/status: unexpected answer")
    }
}

/// The status code and body of an HTTP/1.1 response with a `Content-Length` (or read to the end).
pub fn parse_response(resp: &[u8]) -> anyhow::Result<(u16, String)> {
    let text = String::from_utf8_lossy(resp);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response"))?;
    let code = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed HTTP status line"))?;
    Ok((code, body.to_string()))
}

/// Starts the upgrade and waits for its outcome; the line to print on success.
pub fn upgrade(api: &Api, args: &UpgradeArgs) -> anyhow::Result<String> {
    let before = api.status()?;
    let mut body = json!({ "allow_rules_downgrade": args.allow_rules_downgrade });
    if let Some(f) = &args.fault {
        body["fault"] = json!(f);
    }
    let (code, answer) = api.call("POST", "/upgrade", Some(&body.to_string()))?;
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap_or_default();
    let id = match code {
        202 => answer["id"]
            .as_str()
            .ok_or_else(|| anyhow!("POST /upgrade: no id in {answer}"))?
            .to_string(),
        409 => bail!(
            "an upgrade is already running ({})",
            answer["id"].as_str().unwrap_or("?")
        ),
        _ => bail!("POST /upgrade: HTTP {code}: {answer}"),
    };
    let deadline = Instant::now() + args.timeout;
    loop {
        std::thread::sleep(POLL);
        // While the processes change hands a request may fail: retry.
        if let Ok(s) = api.status()
            && s.id.as_deref() == Some(id.as_str())
        {
            match s.state {
                UpgradeState::Succeeded => {
                    let freeze = s
                        .last_upgrade
                        .map_or_else(|| "?".into(), |u| u.freeze_ms.to_string());
                    return Ok(format!(
                        "upgrade {id} succeeded: pid {} -> {} ({}), frozen {freeze} ms",
                        before.pid, s.pid, s.build
                    ));
                }
                UpgradeState::Failed => bail!(
                    "upgrade {id} failed ({}): {}; pid {} runs on",
                    s.phase.unwrap_or_default(),
                    s.error.unwrap_or_default(),
                    s.pid
                ),
                UpgradeState::Running | UpgradeState::Idle => {}
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "upgrade {id}: no outcome within {} s",
                args.timeout.as_secs()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_the_upgrade_command() {
        assert_eq!(
            parse(&args(&["--config", "n.toml"])),
            Ok(UpgradeArgs {
                config: PathBuf::from("n.toml"),
                allow_rules_downgrade: false,
                timeout: DEFAULT_TIMEOUT,
                fault: None,
            })
        );
        let a = parse(&args(&[
            "--allow-rules-downgrade",
            "--config=n.toml",
            "--timeout",
            "5",
        ]))
        .expect("parses");
        assert!(a.allow_rules_downgrade);
        assert_eq!(a.timeout, Duration::from_secs(5));
        for (bad, why) in [
            (vec![], "needs --config"),
            (vec!["--config", "n", "--timeout", "0"], "seconds >= 1"),
            (vec!["--config", "n", "--frob"], "unknown argument"),
        ] {
            let e = parse(&args(&bad)).expect_err("bad");
            assert!(e.contains(why), "{bad:?}: {e}");
        }
        let fault = parse(&args(&["--config", "n", "--fault", "decline"]));
        if cfg!(feature = "test-control") {
            assert_eq!(fault.expect("parses").fault.as_deref(), Some("decline"));
        } else {
            assert!(fault.is_err());
        }
    }

    #[test]
    fn wildcard_admin_addresses_are_reached_over_loopback() {
        let t = |a: &str| admin_target(a.parse().expect("addr")).to_string();
        assert_eq!(t("0.0.0.0:8080"), "127.0.0.1:8080");
        assert_eq!(t("[::]:8080"), "[::1]:8080");
        assert_eq!(t("10.0.0.5:8080"), "10.0.0.5:8080");
    }

    #[test]
    fn responses_are_parsed() {
        let r = b"HTTP/1.1 202 Accepted\r\ncontent-length: 9\r\n\r\n{\"id\":1}\n";
        assert_eq!(parse_response(r).expect("ok"), (202, "{\"id\":1}\n".into()));
        assert!(parse_response(b"garbage").is_err());
    }

    fn status(state: &str, id: Option<&str>, pid: u32) -> String {
        json!({
            "state": state, "id": id, "phase": "ready", "error": if state == "failed" { "not ready" } else { "" },
            "pid": pid, "build": "ircd 9.9.9", "started_unix_ms": 1, "finished_unix_ms": null,
            "last_upgrade": if state == "succeeded" { json!({"unix_ms": 5, "freeze_ms": 7}) } else { json!(null) },
        })
        .to_string()
    }

    /// An admin API answering `POST /upgrade` with id `u1` and every status request with the next of `statuses`
    /// (the last one repeating); records the requests.
    fn fake_api(statuses: Vec<String>) -> (Api, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            let mut next = 0;
            for conn in l.incoming() {
                let Ok(mut c) = conn else { return };
                let mut buf = [0u8; 4096];
                let n = c.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                log.lock().expect("lock").push(req.clone());
                let (code, body) = if req.starts_with("POST /upgrade ") {
                    ("202 Accepted", "{\"id\":\"u1\"}".to_string())
                } else {
                    let s = statuses[next.min(statuses.len() - 1)].clone();
                    next += 1;
                    ("200 OK", s)
                };
                let _ = write!(
                    c,
                    "HTTP/1.1 {code}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let api = Api {
            addr,
            token: Some(AdminToken("t".repeat(16))),
        };
        (api, seen)
    }

    fn upgrade_args() -> UpgradeArgs {
        UpgradeArgs {
            config: PathBuf::from("n.toml"),
            allow_rules_downgrade: true,
            timeout: Duration::from_secs(5),
            fault: None,
        }
    }

    #[test]
    fn waits_for_the_successor_with_the_same_id() {
        let (api, seen) = fake_api(vec![
            status("idle", None, 10),
            status("running", Some("u1"), 10),
            status("succeeded", Some("u0"), 10),
            status("succeeded", Some("u1"), 11),
        ]);
        let line = upgrade(&api, &upgrade_args()).expect("succeeded");
        assert_eq!(
            line,
            "upgrade u1 succeeded: pid 10 -> 11 (ircd 9.9.9), frozen 7 ms"
        );
        let seen = seen.lock().expect("lock");
        let post = seen.iter().find(|r| r.starts_with("POST")).expect("posted");
        assert!(post.contains("Authorization: Bearer tttt"), "{post}");
        assert!(post.ends_with("{\"allow_rules_downgrade\":true}"), "{post}");
    }

    #[test]
    fn reports_a_rolled_back_upgrade() {
        let (api, _) = fake_api(vec![
            status("idle", None, 10),
            status("failed", Some("u1"), 10),
        ]);
        let e = upgrade(&api, &upgrade_args()).expect_err("failed");
        assert_eq!(
            e.to_string(),
            "upgrade u1 failed (ready): not ready; pid 10 runs on"
        );
    }
}
