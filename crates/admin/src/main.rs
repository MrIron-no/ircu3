//! `ircu3-admin`: the network admin web UI of an ircu3 mesh (see the library docs and docs/operating.md, "Network
//! admin UI").

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, bail};

const USAGE: &str = "\
usage:
  ircu3-admin --config <admin.toml>   serve the admin UI
  ircu3-admin hash-password            print the argon2id hash of a password for [[user]]: asks for it twice
                                       (not echoed) at a terminal, else reads one line from stdin
  ircu3-admin --version";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve(PathBuf),
    HashPassword,
    Version,
    Help,
}

fn parse_args(args: &[String]) -> anyhow::Result<Command> {
    match args {
        [] => bail!("{USAGE}"),
        [flag] if flag == "--help" || flag == "-h" => Ok(Command::Help),
        [flag] if flag == "--version" || flag == "-V" => Ok(Command::Version),
        [cmd] if cmd == "hash-password" => Ok(Command::HashPassword),
        [cmd, ..] if cmd == "hash-password" => {
            bail!("hash-password reads the password from stdin, never from the command line")
        }
        [flag, path] if flag == "--config" || flag == "-c" => Ok(Command::Serve(path.into())),
        _ => bail!("{USAGE}"),
    }
}

/// The password in `input`: its first line without the line ending; never empty.
fn password_from_input(input: &str) -> anyhow::Result<&str> {
    let line = input.lines().next().unwrap_or_default();
    if line.is_empty() {
        bail!("no password on stdin");
    }
    Ok(line)
}

/// Asks for a line on the terminal with echo off (the prompt goes to stderr, so the hash alone goes to stdout), and
/// turns echo back on afterwards, also when reading fails. Echo is switched with `stty` on the inherited terminal.
fn prompt_hidden(prompt: &str) -> anyhow::Result<String> {
    let stty = |arg: &str| {
        std::process::Command::new("stty")
            .arg(arg)
            .stdin(std::process::Stdio::inherit())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let mut err = std::io::stderr();
    write!(err, "{prompt}")?;
    err.flush()?;
    if !stty("-echo") {
        bail!("cannot turn off terminal echo (stty); pipe the password on stdin instead");
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    stty("echo");
    writeln!(err)?;
    read.context("reading the password")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args)? {
        Command::Help => println!("{USAGE}"),
        Command::Version => println!("ircu3-admin {}", env!("CARGO_PKG_VERSION")),
        Command::HashPassword => {
            let password = if std::io::stdin().is_terminal() {
                let first = prompt_hidden("Password: ")?;
                let again = prompt_hidden("Again: ")?;
                if first != again {
                    bail!("the passwords differ");
                }
                if first.is_empty() {
                    bail!("empty password");
                }
                first
            } else {
                let mut input = String::new();
                std::io::stdin()
                    .read_to_string(&mut input)
                    .context("reading stdin")?;
                password_from_input(&input)?.to_owned()
            };
            println!("{}", ircu3_host::auth::hash_password(&password)?);
        }
        Command::Serve(path) => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "info".into()),
                )
                .init();
            let (serve, cfg) = ircu3_admin::config::load(&path)?;
            let rt = tokio::runtime::Runtime::new().context("tokio runtime")?;
            rt.block_on(ircu3_admin::api::run(serve, cfg))?;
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
    fn arguments() {
        assert_eq!(
            parse_args(&args(&["--config", "/etc/a.toml"])).expect("serve"),
            Command::Serve("/etc/a.toml".into())
        );
        assert_eq!(
            parse_args(&args(&["hash-password"])).expect("hash"),
            Command::HashPassword
        );
        let e = parse_args(&args(&["hash-password", "secret"])).expect_err("argv password");
        assert!(format!("{e}").contains("stdin"), "{e}");
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&args(&["--config"])).is_err());
        assert_eq!(
            parse_args(&args(&["--version"])).expect("v"),
            Command::Version
        );
    }

    #[test]
    fn password_is_the_first_line() {
        assert_eq!(password_from_input("s3cret\n").expect("pw"), "s3cret");
        assert_eq!(password_from_input("a b\r\nrest").expect("pw"), "a b");
        assert!(password_from_input("").is_err());
        assert!(password_from_input("\nx").is_err());
    }
}
