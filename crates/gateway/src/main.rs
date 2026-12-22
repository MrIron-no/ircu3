//! `ircu3-gateway`: runs the gateway member of an ircu3 mesh, the process that hosts the P10 border. It is a full
//! mesh member with the same node and server as `ircd` (`ircu3-host` with `Profile::Gateway`), but it takes no IRC
//! clients: it listens for the mesh, the admin API and P10 servers only.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::path::PathBuf;
use std::process::ExitCode;

use ircu3_host::launch::Profile;
use ircu3_host::{process, upgrade_cli};

const USAGE: &str = "\
Usage: ircu3-gateway --config <path> [--pidfile <path>]
       ircu3-gateway --version
       ircu3-gateway upgrade --config <path> [--allow-rules-downgrade] [--timeout <seconds>]

Runs the gateway member of an ircu3 mesh: a mesh member that hosts the link to a P10
network (ircu2 servers, services). It takes no IRC clients.

Options:
  --config <path>  gateway.toml to load (it names the network.toml to use)
  --pidfile <path> write the server's pid there; a successor rewrites it after an upgrade
  --help           print this help and exit
  --version        print the version (the release tag or git revision built from, as IRC
                   VERSION and the admin API show it) and exit

upgrade            replaces the running gateway's binary ([upgrade] binary, default the
                   running one's path) without dropping a P10 or mesh link: asks the admin
                   API named by gateway.toml (admin_listen, admin_token) and waits for the
                   outcome (default 60 s). Refused (the old binary runs on) when the new
                   one cannot read the state, runs another server identity, or supports a
                   lower rules version than advertised (--allow-rules-downgrade allows
                   that) or than active (never). SIGUSR2 starts one too.

SIGHUP reloads gateway.toml as REHASH does; SIGTERM and SIGINT stop the server.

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
    if args.first().map(String::as_str) == Some("upgrade") {
        return upgrade_cli::parse(&args[1..]).map(Command::Upgrade);
    }
    let mut config = None;
    let mut pidfile = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => config = Some(PathBuf::from(it.next().ok_or("--config needs a path")?)),
            "--pidfile" => {
                pidfile = Some(PathBuf::from(it.next().ok_or("--pidfile needs a path")?));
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
    let profile = Profile::Gateway;
    let program = profile.program();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("{program} {}", ircu3_version::VERSION);
            ExitCode::SUCCESS
        }
        Ok(Command::Run { config, pidfile }) => process::main(profile, config, pidfile),
        Ok(Command::Upgrade(up)) => match upgrade_cli::run(&up, profile) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{program}: {e:#}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("{program}: {e}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn run_flags() {
        let want = Ok(Command::Run {
            config: PathBuf::from("/etc/ircu3/gateway.toml"),
            pidfile: Some(PathBuf::from("/run/ircu3-gateway.pid")),
        });
        assert_eq!(
            parse_args(&args(&[
                "--config",
                "/etc/ircu3/gateway.toml",
                "--pidfile",
                "/run/ircu3-gateway.pid"
            ])),
            want
        );
        assert_eq!(
            parse_args(&args(&[
                "--pidfile=/run/ircu3-gateway.pid",
                "--config=/etc/ircu3/gateway.toml"
            ])),
            want
        );
    }

    #[test]
    fn upgrade_and_help() {
        let Ok(Command::Upgrade(up)) = parse_args(&args(&["upgrade", "--config", "gw.toml"]))
        else {
            panic!("an upgrade command");
        };
        assert_eq!(up.config, PathBuf::from("gw.toml"));
        assert_eq!(parse_args(&args(&["-h"])), Ok(Command::Help));
        assert_eq!(
            parse_args(&args(&["--config", "x", "--help"])),
            Ok(Command::Help)
        );
        assert_eq!(parse_args(&args(&["--version"])), Ok(Command::Version));
        assert_eq!(parse_args(&args(&["-V"])), Ok(Command::Version));
        assert!(parse_args(&args(&["--version", "--config", "x"])).is_err());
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
        // The ircd's offline tools are not the gateway's.
        assert_eq!(
            parse_args(&args(&["hash-password"])),
            Err("unknown argument \"hash-password\"".into())
        );
    }
}
