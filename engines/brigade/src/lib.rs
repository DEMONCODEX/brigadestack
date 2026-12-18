//! `brigade` CLI skeleton: the command tree and dispatch for the kept verb set.
//!
//! No subsystem is ported yet. Every verb except `version` fails with
//! [`NotPorted`] and a nonzero exit code. Subsystems arrive as their own
//! library crates under `engines/<subsystem>` and are wired in [`run`].

pub mod cli;

use std::fmt;
use std::process::ExitCode;

use clap::Parser;

pub use cli::{Cli, Command};

/// Version of the `brigade` binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit code for a verb that has no Rust implementation yet. It differs from
/// clap's usage-error code (2) so callers can tell the two apart.
pub const EXIT_NOT_PORTED: u8 = 3;

/// The line `brigade version` prints, identical to `brigade --version`.
pub fn version_line() -> String {
    format!("brigade {VERSION}")
}

/// A verb the Rust CLI accepts but does not implement yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotPorted {
    /// Verb name as typed on the command line.
    pub verb: &'static str,
}

impl fmt::Display for NotPorted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "`brigade {}` is not ported yet: the Rust CLI has no implementation for this verb",
            self.verb
        )
    }
}

impl std::error::Error for NotPorted {}

/// Run one parsed command. Returns the text to print on success.
pub fn run(cli: &Cli) -> Result<String, NotPorted> {
    match &cli.command {
        Command::Version => Ok(version_line()),
        other => Err(NotPorted { verb: other.name() }),
    }
}

/// Parse the process arguments, run the command and map the result to an exit code.
pub fn main_from_env() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("brigade: {err}");
            ExitCode::from(EXIT_NOT_PORTED)
        }
    }
}
