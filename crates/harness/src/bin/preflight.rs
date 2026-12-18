//! `preflight` binary: checks that the host can run the Docker suites.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match ircu3_harness::preflight::run().await {
        Ok(()) => {
            println!("PREFLIGHT OK");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            println!("{failure}");
            eprintln!("detail: {}", failure.detail);
            ExitCode::from(1)
        }
    }
}
