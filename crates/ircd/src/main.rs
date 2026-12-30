//! `ircd`: the command line of an IRC server, a mesh hub or leaf serving IRC clients. The server itself is
//! `ircu3-host` (`process::main` with `Profile::Server`); this binary adds the offline admin tools.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use ircu3_host::launch::Profile;
use ircu3_host::{auth, netadmin, netdiff, netverify, process, tls, upgrade_cli};

mod netsync;

const USAGE: &str = "\
Usage: ircd --config <path> [--pidfile <path>]
       ircd --version
       ircd upgrade --config <path> [--allow-rules-downgrade] [--timeout <seconds>]
       ircd hash-password < <password-file>
       ircd pin <cert.pem>
       ircd network keygen [--out <secret-file>]
       ircd network sign --key <secret-file> [--current <file>] [--version <n>] [--out <file>] <network.toml>
       ircd network verify --admin-key <hex> [--member-pins yaml|json] <chain.json|->
       ircd network export [--json] [--out <file>] <config.json|->
       ircd network diff [--json] <old> <new>
       ircd network pull [--url <url>] [--token-file <file>] [--ssh <host>] [--base <file>]
                         [--out <dir>] [<network.toml>]
       ircd network push [--key <secret-file>] [--url <url>] [--token-file <file>] [--ssh <host>]
                         [--base <file> | --no-base] [--fetch] [--copy <dest>]... [--out <dir>]
                         [--dry-run] [--yes] [<network.toml>]
       ircd network edit [--key <secret-file>] [--url <url>] [--token-file <file>] [--ssh <host>]
                         [--copy <dest>]... [--out <dir>] [--dry-run] [--yes]

Runs one mesh IRC node, or administers the signed network config.

Options:
  --config <path>  node.toml to load (it names the network.toml to use)
  --pidfile <path> write the server's pid there; a successor rewrites it after an upgrade
  --help           print this help and exit
  --version        print the version (the release tag or git revision built from, as IRC
                   VERSION and the admin API show it) and exit

upgrade            replaces the running server's binary ([upgrade] binary, default the
                   running one's path) without dropping a client or a mesh link: asks the
                   admin API named by node.toml (admin_listen, admin_token) and waits for
                   the outcome (default 60 s). Refused (the old binary runs on) when the
                   new one cannot read the state, runs another server identity, or
                   supports a lower rules version than advertised (--allow-rules-downgrade
                   allows that) or than active (never). SIGUSR2 starts one too.

hash-password      reads one password line from stdin and prints its argon2id PHC string
                   (random salt, m=19456 KiB, t=2, p=1) for an [[oper]] or [[webirc]] password_hash.
pin                prints both pins of the (first) certificate in <cert.pem>, as network.toml
                   lists them for a member: `cert_sha256 <hex>`, the SHA-256 of the
                   certificate (DER), which every renewal changes, and `key_sha256 <hex>`,
                   the SHA-256 of its public key (SubjectPublicKeyInfo, DER), which a
                   renewal that keeps the key does not. The same as
                   openssl x509 -in cert.pem -outform der | sha256sum
                   openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der | sha256sum
network keygen     generates an ed25519 network admin key from the OS random number
                   generator. Prints `secret <hex>` and `public <hex>`; with --out, writes
                   the secret key to a new file (mode 0600) and prints only the public key.
                   Put the public key into every node.toml as network_admin_key.
network sign       signs the network described by network.toml (JSON: {\"config\": ..,
                   \"signature\": ..}) for POST /network-config. The config version is the
                   signing time in Unix milliseconds; --version <n> sets it instead. With
                   --current (the network's chain from GET /network-chain, a network cache or
                   the last signed config) refuses a version not above the current config's,
                   e.g. when this machine's clock is behind. The secret key file must be mode
                   0600 or stricter. Output goes to --out, else to stdout.
network verify     verifies a signed network config chain (GET /network-chain, a node's
                   network cache, or one signed config) offline against the network admin
                   public key (network_admin_key), the only trust anchor; - reads stdin.
                   Prints the network, head version and members (names, ids, pins); exits
                   non-zero if anything does not verify. --member-pins prints instead only
                   cservice-api's irc.member_pins block for the head's members (the summary
                   then goes to stderr).
network export     writes the network config in a JSON document as network.toml (with --json:
                   as the config's JSON) to --out, else to stdout: the running config
                   (GET /network-config), the head of a chain (GET /network-chain, a network
                   cache; it must verify, though not against an admin key) or a signed
                   config; - reads stdin. Signing the exported file gives the same config
                   (the version and admin key aside), so it can replace a stale local copy.
                   Comments of a hand-written file are not kept.
network diff       prints what changes from the config in <old> to the one in <new>, field by
                   field (+ added, - removed, ~ changed; members by name, links as pairs),
                   then warnings about disruptive changes (DANGER: a member removed, the
                   admin key or network name changed, the P10 border removed; caution:
                   links removed, members re-pinned, features switched, the vote total).
                   Each side is a JSON document as for export, or a network.toml (named
                   *.toml, or not JSON), which takes the version and admin key of the other
                   side. --json prints {\"changes\": [..], \"warnings\": [..]} instead.
network pull       fetches the running config from a member (GET /network-config) and writes
                   it as <network.toml> (default ./network.toml), and the answer as the base
                   file (--base, default ./network.base.json) that records which config it
                   is. A <network.toml> that differs is first kept in --out.
network push       signs <network.toml> as the next version above the base (its version is
                   the signing time), shows the diff with warnings, asks (unless --yes) and
                   posts it with If-Match on the base's head. When the network's config
                   changed since the base (HTTP 412) nothing changes: it prints what changed
                   on the network and how the file differs from the running config; pull
                   again and redo the edit. After the post it reads the chain back and says
                   whether the config was applied, applied over a change posted at another
                   member at the same moment (showing what it undid; exit status 1), or
                   overtaken by one; an applied push updates the base file. --no-base posts
                   without a precondition; --fetch signs against the running config fetched
                   first (for a clock that is behind; without a base file it becomes the
                   base, and with no config yet the post is the network's first);
                   --dry-run signs without posting; --copy scp's the file to each <dest>
                   once accepted (e.g. root@hub1:/etc/ircu3/network.toml).
network edit       fetches the running config, opens it in $VISUAL, $EDITOR or vi, and when
                   the file changed shows the diff with warnings, asks (unless --yes),
                   signs and posts it with If-Match. On HTTP 412 it shows what changed on
                   the network and offers to reopen the editor with your file, to redo the
                   edit on the new running config. An edit not posted is kept in --out.
                   pull, push and edit: --key (IRCU3_ADMIN_KEY, default ./admin.key) is the
                   secret key; --url (IRCU3_ADMIN_URL, default http://127.0.0.1:8080) a
                   member's admin API; the admin token is read from --token-file
                   (IRCU3_ADMIN_TOKEN_FILE) or IRCU3_ADMIN_TOKEN and never printed; --ssh
                   reaches the admin API through an SSH tunnel to <host> (--url is then as
                   seen from there); --out (default ./netconfig-history) keeps the signed
                   files, fetched configs and replaced files.

SIGHUP reloads node.toml as REHASH does; SIGTERM and SIGINT stop the server.

Logging is controlled by RUST_LOG (default: info).";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Run {
        config: PathBuf,
        pidfile: Option<PathBuf>,
    },
    Upgrade(upgrade_cli::UpgradeArgs),
    HashPassword,
    Pin {
        cert: PathBuf,
    },
    Keygen {
        out: Option<PathBuf>,
    },
    Sign {
        key: PathBuf,
        /// An explicit version; the signing time in Unix milliseconds when absent.
        version: Option<u64>,
        /// The network's current config (a chain document or a signed config), to check the new version against.
        current: Option<PathBuf>,
        input: PathBuf,
        out: Option<PathBuf>,
    },
    Verify {
        admin_key: [u8; 32],
        input: PathBuf,
        member_pins: Option<netverify::PinsFormat>,
    },
    Export {
        input: PathBuf,
        json: bool,
        out: Option<PathBuf>,
    },
    Diff {
        old: PathBuf,
        new: PathBuf,
        json: bool,
    },
    /// `ircd network pull|push|edit`: talk to a member's admin API.
    NetSync(netsync::SyncArgs),
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Command::Help);
    }
    if let [flag] = args
        && (flag == "--version" || flag == "-V")
    {
        return Ok(Command::Version);
    }
    match args.first().map(String::as_str) {
        Some("network") => parse_network_args(&args[1..]),
        Some("upgrade") => upgrade_cli::parse(&args[1..]).map(Command::Upgrade),
        Some("hash-password") => match args.get(1) {
            None => Ok(Command::HashPassword),
            Some(other) => Err(format!(
                "unknown argument {other:?}: hash-password reads the password from stdin"
            )),
        },
        Some("pin") => match &args[1..] {
            [cert] if !cert.starts_with('-') => Ok(Command::Pin {
                cert: PathBuf::from(cert),
            }),
            _ => Err("pin needs one certificate file: ircd pin <cert.pem>".into()),
        },
        _ => parse_run_args(args),
    }
}

/// `ircd network keygen|sign|verify …`.
fn parse_network_args(args: &[String]) -> Result<Command, String> {
    let sub = args.first().ok_or(
        "network needs a subcommand: keygen, sign, verify, export, diff, pull, push or edit",
    )?;
    let env = |name: &str| std::env::var(name).ok();
    let sync = |sub| netsync::parse(sub, &args[1..], env).map(Command::NetSync);
    match sub.as_str() {
        "verify" => return parse_verify_args(&args[1..]),
        "export" => return parse_export_args(&args[1..]),
        "diff" => return parse_diff_args(&args[1..]),
        "pull" => return sync(netsync::Sub::Pull),
        "push" => return sync(netsync::Sub::Push),
        "edit" => return sync(netsync::Sub::Edit),
        _ => {}
    }
    let mut key = None;
    let mut version = None;
    let mut current = None;
    let mut out = None;
    let mut input = None;
    let mut it = args[1..].iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match arg.as_str() {
            "--out" => out = Some(value("--out")?),
            "--key" if sub == "sign" => key = Some(value("--key")?),
            "--in" if sub == "sign" => input = Some(value("--in")?),
            "--current" if sub == "sign" => current = Some(value("--current")?),
            "--version" if sub == "sign" => {
                let v = value("--version")?;
                let n = v
                    .to_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| format!("--version {v:?} is not a number >= 1"))?;
                version = Some(n);
            }
            other if sub == "sign" && !other.starts_with('-') && input.is_none() => {
                input = Some(PathBuf::from(other));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    match sub.as_str() {
        "keygen" => Ok(Command::Keygen { out }),
        "sign" => Ok(Command::Sign {
            key: key.ok_or("network sign needs --key <secret-file>")?,
            version,
            current,
            input: input.ok_or("network sign needs a network.toml")?,
            out,
        }),
        other => Err(format!(
            "unknown network subcommand {other:?}: expected keygen, sign, verify, export, diff, pull, push or edit"
        )),
    }
}

/// `ircd network export [--json] [--out <file>] <config.json|->`.
fn parse_export_args(args: &[String]) -> Result<Command, String> {
    let mut json = false;
    let mut out = None;
    let mut input = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--toml" => json = false,
            "--out" => out = Some(PathBuf::from(it.next().ok_or("--out needs a value")?)),
            other if (other == "-" || !other.starts_with('-')) && input.is_none() => {
                input = Some(PathBuf::from(other));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Command::Export {
        input: input.ok_or("network export needs a config file (or - for stdin)")?,
        json,
        out,
    })
}

/// `ircd network diff [--json] <old> <new>`.
fn parse_diff_args(args: &[String]) -> Result<Command, String> {
    let mut json = false;
    let mut files = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other if other == "-" || !other.starts_with('-') => files.push(PathBuf::from(other)),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if files.iter().filter(|f| f.as_os_str() == "-").count() > 1 {
        return Err("network diff reads stdin for one side only".into());
    }
    match <[PathBuf; 2]>::try_from(files) {
        Ok([old, new]) => Ok(Command::Diff { old, new, json }),
        Err(_) => Err("network diff needs two files: <old> <new>".into()),
    }
}

/// The bytes of `path`, or of stdin for `-`.
fn read_input(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    if path.as_os_str() == "-" {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut bytes).context("reading stdin")?;
        return Ok(bytes);
    }
    std::fs::read(path).with_context(|| format!("{}: cannot read", path.display()))
}

/// `text` to `out`, else to stdout.
fn write_output(out: Option<PathBuf>, text: &str) -> anyhow::Result<()> {
    match out {
        Some(path) => {
            std::fs::write(&path, text).with_context(|| format!("{}: cannot write", path.display()))
        }
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

/// `ircd network verify --admin-key <hex> [--member-pins yaml|json] <chain.json|->`.
fn parse_verify_args(args: &[String]) -> Result<Command, String> {
    let mut admin_key = None;
    let mut member_pins = None;
    let mut input = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--admin-key" => {
                let key = netverify::parse_root_key(value("--admin-key")?)
                    .map_err(|e| format!("--admin-key: {e}"))?;
                admin_key = Some(key);
            }
            "--member-pins" => member_pins = Some(value("--member-pins")?.parse()?),
            other if (other == "-" || !other.starts_with('-')) && input.is_none() => {
                input = Some(PathBuf::from(other));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Command::Verify {
        admin_key: admin_key.ok_or("network verify needs --admin-key <hex>")?,
        input: input.ok_or("network verify needs a chain file (or - for stdin)")?,
        member_pins,
    })
}

fn parse_run_args(args: &[String]) -> Result<Command, String> {
    let mut config = None;
    let mut pidfile = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => {
                let path = it.next().ok_or("--config needs a path")?;
                config = Some(PathBuf::from(path));
            }
            "--pidfile" => {
                let path = it.next().ok_or("--pidfile needs a path")?;
                pidfile = Some(PathBuf::from(path));
            }
            other => {
                if let Some(path) = other.strip_prefix("--config=") {
                    config = Some(PathBuf::from(path));
                } else if let Some(path) = other.strip_prefix("--pidfile=") {
                    pidfile = Some(PathBuf::from(path));
                } else {
                    return Err(format!("unknown argument {other:?}"));
                }
            }
        }
    }
    config
        .map(|config| Command::Run { config, pidfile })
        .ok_or_else(|| "missing --config <path>".to_string())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (config, pidfile) = match parse_args(&args) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("ircd {}", ircu3_version::VERSION);
            return ExitCode::SUCCESS;
        }
        Ok(Command::Run { config, pidfile }) => (config, pidfile),
        Ok(Command::Upgrade(up)) => {
            return match upgrade_cli::run(&up, Profile::Server) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ircd: {e:#}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(admin) => {
            return match run_admin_command(admin) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ircd: {e:#}");
                    ExitCode::FAILURE
                }
            };
        }
        Err(e) => {
            eprintln!("ircd: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    process::main(Profile::Server, config, pidfile)
}

/// The password in `input` (stdin of `ircd hash-password`): one line, its line ending removed.
fn password_from_input(input: &str) -> anyhow::Result<&str> {
    let line = input.strip_suffix('\n').unwrap_or(input);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() {
        anyhow::bail!("no password on stdin");
    }
    if line.contains(['\n', '\r']) {
        anyhow::bail!("expected one password line on stdin");
    }
    Ok(line)
}

/// `ircd hash-password`, `ircd pin` and `ircd network keygen|sign|verify|export|diff`: offline admin tools, no
/// runtime; `ircd network pull|push|edit`, which talk to a member's admin API.
fn run_admin_command(cmd: Command) -> anyhow::Result<()> {
    match cmd {
        Command::HashPassword => {
            let mut input = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
                .context("reading the password from stdin")?;
            println!("{}", auth::hash_password(password_from_input(&input)?)?);
        }
        Command::Pin { cert } => {
            let (cert_sha256, key_sha256) = tls::pem_pins(&cert)?;
            println!("cert_sha256 {cert_sha256}\nkey_sha256 {key_sha256}");
        }
        Command::Keygen { out: None } => {
            print!("{}", netadmin::keygen_text(&netadmin::generate_secret()?));
        }
        Command::Keygen { out: Some(path) } => {
            let secret = netadmin::generate_secret()?;
            netadmin::write_secret(&path, &secret)?;
            println!(
                "public {}",
                hex::encode(ircu3_core::netconfig::public_key(&secret))
            );
        }
        Command::Sign {
            key,
            version,
            current,
            input,
            out,
        } => {
            let secret = netadmin::read_secret(&key)?;
            let current = current
                .map(|path| netadmin::current_version(&path))
                .transpose()?
                .flatten();
            let version = netadmin::signing_version(netadmin::unix_millis()?, version, current)?;
            let signed = netadmin::sign_file(&input, version, &secret)?;
            let json = serde_json::to_string_pretty(&signed)?;
            write_output(out, &format!("{json}\n"))?;
        }
        Command::Verify {
            admin_key,
            input,
            member_pins,
        } => {
            let bytes = read_input(&input)?;
            let report = netverify::run(&bytes, &admin_key, member_pins)?;
            eprint!("{}", report.stderr);
            print!("{}", report.stdout);
        }
        Command::Export { input, json, out } => {
            let bytes = read_input(&input)?;
            let doc =
                netadmin::config_from_json(&bytes).with_context(|| input.display().to_string())?;
            let text = if json {
                format!("{}\n", serde_json::to_string_pretty(&doc.config)?)
            } else {
                netadmin::to_network_toml(&doc.config)?
            };
            write_output(out, &text)?;
        }
        Command::Diff { old, new, json } => {
            let old = netadmin::DiffSide::read(&old, &read_input(&old)?)?;
            let new = netadmin::DiffSide::read(&new, &read_input(&new)?)?;
            let diff = netadmin::diff_sides(&old, &new)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                print!("{}", netdiff::render(&diff));
            }
        }
        Command::NetSync(args) => netsync::run(&args)?,
        Command::Help | Command::Version | Command::Run { .. } | Command::Upgrade(_) => {
            unreachable!("not an admin command")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn help_flag() {
        assert_eq!(parse_args(&args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse_args(&args(&["-h"])), Ok(Command::Help));
        // --help wins even next to other arguments.
        assert_eq!(
            parse_args(&args(&["--config", "x", "--help"])),
            Ok(Command::Help)
        );
    }

    #[test]
    fn version_flag() {
        assert_eq!(parse_args(&args(&["--version"])), Ok(Command::Version));
        assert_eq!(parse_args(&args(&["-V"])), Ok(Command::Version));
        // Only on its own.
        assert!(parse_args(&args(&["--version", "--config", "x"])).is_err());
    }

    #[test]
    fn config_flag() {
        let want = Ok(Command::Run {
            config: PathBuf::from("/etc/ircu3/node.toml"),
            pidfile: None,
        });
        assert_eq!(
            parse_args(&args(&["--config", "/etc/ircu3/node.toml"])),
            want
        );
        assert_eq!(parse_args(&args(&["--config=/etc/ircu3/node.toml"])), want);
    }

    #[test]
    fn pidfile_flag() {
        let want = Ok(Command::Run {
            config: PathBuf::from("n.toml"),
            pidfile: Some(PathBuf::from("/run/ircd.pid")),
        });
        assert_eq!(
            parse_args(&args(&["--config", "n.toml", "--pidfile", "/run/ircd.pid"])),
            want
        );
        assert_eq!(
            parse_args(&args(&["--pidfile=/run/ircd.pid", "--config=n.toml"])),
            want
        );
        assert_eq!(
            parse_args(&args(&["--config", "n.toml", "--pidfile"])),
            Err("--pidfile needs a path".into())
        );
    }

    #[test]
    fn hash_password_args() {
        assert_eq!(
            parse_args(&args(&["hash-password"])),
            Ok(Command::HashPassword)
        );
        let e = parse_args(&args(&["hash-password", "secret"])).expect_err("no argv password");
        assert!(e.contains("stdin"), "{e}");
    }

    #[test]
    fn pin_args() {
        assert_eq!(
            parse_args(&args(&["pin", "hub1.crt"])),
            Ok(Command::Pin {
                cert: PathBuf::from("hub1.crt")
            })
        );
        for bad in [
            vec!["pin"],
            vec!["pin", "a.crt", "b.crt"],
            vec!["pin", "--x"],
        ] {
            let e = parse_args(&args(&bad)).expect_err("refused");
            assert!(e.contains("ircd pin <cert.pem>"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn password_is_one_line_of_stdin() {
        assert_eq!(password_from_input("pw\n").expect("ok"), "pw");
        assert_eq!(password_from_input("pw\r\n").expect("ok"), "pw");
        assert_eq!(password_from_input("p w").expect("ok"), "p w");
        for bad in ["", "\n", "\r\n", "a\nb\n", "a\rb"] {
            assert!(password_from_input(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn network_keygen_args() {
        assert_eq!(
            parse_args(&args(&["network", "keygen"])),
            Ok(Command::Keygen { out: None })
        );
        assert_eq!(
            parse_args(&args(&["network", "keygen", "--out", "admin.key"])),
            Ok(Command::Keygen {
                out: Some(PathBuf::from("admin.key"))
            })
        );
        assert_eq!(
            parse_args(&args(&["network", "keygen", "--key", "x"])),
            Err("unknown argument \"--key\"".into())
        );
    }

    #[test]
    fn network_sign_args() {
        let want = Ok(Command::Sign {
            key: PathBuf::from("admin.key"),
            version: Some(2),
            current: None,
            input: PathBuf::from("network.toml"),
            out: Some(PathBuf::from("signed.json")),
        });
        assert_eq!(
            parse_args(&args(&[
                "network",
                "sign",
                "--key",
                "admin.key",
                "--version",
                "2",
                "--out",
                "signed.json",
                "network.toml"
            ])),
            want
        );
        assert_eq!(
            parse_args(&args(&[
                "network",
                "sign",
                "--in",
                "network.toml",
                "--key",
                "admin.key",
                "--out",
                "signed.json",
                "--version",
                "2"
            ])),
            want
        );
        // Without --version the tool stamps the signing time; --current names the config to check it against.
        assert_eq!(
            parse_args(&args(&[
                "network",
                "sign",
                "--key",
                "admin.key",
                "--current",
                "chain.json",
                "network.toml"
            ])),
            Ok(Command::Sign {
                key: PathBuf::from("admin.key"),
                version: None,
                current: Some(PathBuf::from("chain.json")),
                input: PathBuf::from("network.toml"),
                out: None,
            })
        );
        for (bad, why) in [
            (vec!["network"], "network needs a subcommand"),
            (vec!["network", "frob"], "unknown network subcommand"),
            (
                vec!["network", "sign", "--version", "1", "n.toml"],
                "needs --key",
            ),
            (
                vec!["network", "sign", "--key", "k", "--current"],
                "--current needs a value",
            ),
            (
                vec!["network", "keygen", "--current", "c.json"],
                "unknown argument",
            ),
            (
                vec!["network", "sign", "--key", "k", "--version", "1"],
                "needs a network.toml",
            ),
            (
                vec!["network", "sign", "--key", "k", "--version", "0", "n"],
                "is not a number >= 1",
            ),
            (vec!["network", "sign", "--key"], "--key needs a value"),
            (
                vec!["network", "sign", "--key", "k", "--version", "1", "a", "b"],
                "unknown argument",
            ),
        ] {
            let e = parse_args(&args(&bad)).expect_err("bad");
            assert!(e.contains(why), "{bad:?}: {e}");
        }
        assert_eq!(
            parse_args(&args(&["network", "sign", "--help"])),
            Ok(Command::Help)
        );
    }

    #[test]
    fn network_export_and_diff_args() {
        assert_eq!(
            parse_args(&args(&["network", "export", "running.json"])),
            Ok(Command::Export {
                input: PathBuf::from("running.json"),
                json: false,
                out: None,
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "network", "export", "--json", "--out", "c.json", "-"
            ])),
            Ok(Command::Export {
                input: PathBuf::from("-"),
                json: true,
                out: Some(PathBuf::from("c.json")),
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "network",
                "diff",
                "--json",
                "a.json",
                "network.toml"
            ])),
            Ok(Command::Diff {
                old: PathBuf::from("a.json"),
                new: PathBuf::from("network.toml"),
                json: true,
            })
        );
        for (bad, why) in [
            (vec!["network", "export"], "needs a config file"),
            (vec!["network", "export", "a", "b"], "unknown argument"),
            (vec!["network", "export", "--out"], "--out needs a value"),
            (vec!["network", "diff", "a"], "needs two files"),
            (vec!["network", "diff", "a", "b", "c"], "needs two files"),
            (vec!["network", "diff", "-", "-"], "one side only"),
            (vec!["network", "diff", "--x", "a", "b"], "unknown argument"),
        ] {
            let e = parse_args(&args(&bad)).expect_err("bad");
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }

    #[test]
    fn network_pull_push_edit_args() {
        for (sub, want) in [
            ("pull", netsync::Sub::Pull),
            ("push", netsync::Sub::Push),
            ("edit", netsync::Sub::Edit),
        ] {
            match parse_args(&args(&["network", sub, "--url", "http://127.0.0.1:9"])) {
                Ok(Command::NetSync(a)) => {
                    assert_eq!(a.sub, want);
                    assert_eq!(a.url, "http://127.0.0.1:9");
                }
                other => panic!("{sub}: {other:?}"),
            }
        }
        match parse_args(&args(&["network", "push", "--fetch", "n.toml"])) {
            Ok(Command::NetSync(a)) => {
                assert!(a.fetch);
                assert_eq!(a.file, PathBuf::from("n.toml"));
            }
            other => panic!("{other:?}"),
        }
        let e = parse_args(&args(&["network", "pull", "--fetch"])).expect_err("bad");
        assert!(e.contains("not an option of network pull"), "{e}");
        assert_eq!(
            parse_args(&args(&["network", "edit", "--help"])),
            Ok(Command::Help)
        );
    }

    #[test]
    fn network_verify_args() {
        let key = "ab".repeat(32);
        assert_eq!(
            parse_args(&args(&[
                "network",
                "verify",
                "--admin-key",
                &key,
                "chain.json"
            ])),
            Ok(Command::Verify {
                admin_key: [0xab; 32],
                input: PathBuf::from("chain.json"),
                member_pins: None,
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "network",
                "verify",
                "--member-pins",
                "json",
                "-",
                "--admin-key",
                &key,
            ])),
            Ok(Command::Verify {
                admin_key: [0xab; 32],
                input: PathBuf::from("-"),
                member_pins: Some(netverify::PinsFormat::Json),
            })
        );
        for (bad, why) in [
            (vec!["network", "verify", "c.json"], "needs --admin-key"),
            (
                vec!["network", "verify", "--admin-key", &key],
                "needs a chain file",
            ),
            (
                vec!["network", "verify", "--admin-key", "xyz", "c.json"],
                "not 64 hex digits",
            ),
            (
                vec![
                    "network",
                    "verify",
                    "--admin-key",
                    &key,
                    "--member-pins",
                    "toml",
                    "c.json",
                ],
                "expected yaml or json",
            ),
            (
                vec!["network", "verify", "--admin-key", &key, "a", "b"],
                "unknown argument",
            ),
            (
                vec!["network", "sign", "--admin-key", &key, "n.toml"],
                "unknown argument",
            ),
        ] {
            let e = parse_args(&args(&bad)).expect_err("bad");
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }

    #[test]
    fn bad_args() {
        assert_eq!(
            parse_args(&args(&[])),
            Err("missing --config <path>".into())
        );
        assert_eq!(
            parse_args(&args(&["--config"])),
            Err("--config needs a path".into())
        );
        assert_eq!(
            parse_args(&args(&["--frob"])),
            Err("unknown argument \"--frob\"".into())
        );
    }
}
