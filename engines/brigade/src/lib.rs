//! `brigade` Rust CLI: command tree and dispatch for the kept verb set.
//!
//! Wires `brigade-work`, `brigade-verify-engine`, `brigade-memory`, and
//! `brigade-fleet-client` under `work`, `outcome`, `memory`, `handoff`, `node`,
//! and `fleet`. Unported verbs and unported subcommands fail explicitly with
//! [`NotPorted`] and exit code [`EXIT_NOT_PORTED`] (3).

pub mod cli;
pub mod commands;
pub mod hooks;

use std::borrow::Cow;
use std::fmt;
use std::process::ExitCode;

use clap::Parser;

pub use cli::{Cli, Command};

/// Version of the `brigade` binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit code for a verb or subcommand that has no Rust implementation yet.
/// It differs from clap's usage-error code (2) so callers can tell the two apart.
pub const EXIT_NOT_PORTED: u8 = 3;

/// The line `brigade version` prints, identical to `brigade --version`.
pub fn version_line() -> String {
    format!("brigade {VERSION}")
}

/// A verb or subcommand the Rust CLI accepts but does not implement yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotPorted {
    /// Verb or subcommand name as typed on the command line.
    pub verb: Cow<'static, str>,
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

/// The result of executing one parsed CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutcome {
    pub exit_code: u8,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

impl CommandOutcome {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: Some(stdout.into()),
            stderr: None,
        }
    }

    pub fn ok_empty() -> Self {
        Self {
            exit_code: 0,
            stdout: None,
            stderr: None,
        }
    }

    pub fn err(exit_code: u8, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: None,
            stderr: Some(stderr.into()),
        }
    }

    pub fn not_ported(verb: impl Into<Cow<'static, str>>) -> Self {
        let err = NotPorted { verb: verb.into() };
        Self::err(EXIT_NOT_PORTED, format!("brigade: {err}"))
    }
}

/// Run one parsed command and return its stdout/stderr and exit code.
pub fn run(cli: &Cli) -> CommandOutcome {
    match &cli.command {
        Command::Version => CommandOutcome::ok(version_line()),
        Command::Work(args) => commands::work::dispatch(args),
        Command::Outcome(args) => commands::outcome::dispatch(args),
        Command::Memory(args) => commands::memory::dispatch(args),
        Command::Handoff(args) => commands::handoff::dispatch(args),
        Command::Node(args) => commands::node::dispatch(args),
        Command::Fleet(args) => commands::fleet::dispatch(args),
        other => CommandOutcome::not_ported(other.name()),
    }
}

/// Direct fast path for Git pre-push hook invocations (`work verify push-gate run [--hook-v2]`),
/// bypassing full clap parser construction on the hot hook path (mirrors `src/brigade/cli/__init__.py`).
pub fn push_gate_fast_path(argv: &[std::ffi::OsString]) -> Option<CommandOutcome> {
    let args = argv.get(1..)?;
    if args.len() == 4
        && args[0] == "work"
        && args[1] == "verify"
        && args[2] == "push-gate"
        && args[3] == "run"
    {
        return Some(commands::work_verify_push_gate_hook::run_hook(false));
    }
    if args.len() == 5
        && args[0] == "work"
        && args[1] == "verify"
        && args[2] == "push-gate"
        && args[3] == "run"
        && args[4] == "--hook-v2"
    {
        return Some(commands::work_verify_push_gate_hook::run_hook(true));
    }
    None
}

/// Direct fast path for Claude hook invocations (`work hook-run ...`),
/// bypassing full clap parser construction on the hot hook path
/// (mirrors `src/brigade/cli/__init__.py` fast-path / no-update-notice semantics).
pub fn hook_run_fast_path(argv: &[std::ffi::OsString]) -> Option<CommandOutcome> {
    let args = argv.get(1..)?;
    if args.len() >= 2 && args[0] == "work" && args[1] == "hook-run" {
        return Some(hooks::entry::run_argv(&args[2..]));
    }
    None
}

/// Parse the process arguments, run the command and map the result to an exit code.
pub fn main_from_env() -> ExitCode {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let outcome = push_gate_fast_path(&argv)
        .or_else(|| hook_run_fast_path(&argv))
        .unwrap_or_else(|| run(&Cli::parse_from(&argv)));
    if let Some(out) = outcome.stdout {
        println!("{out}");
    }
    if let Some(err) = outcome.stderr {
        eprintln!("{err}");
    }
    ExitCode::from(outcome.exit_code)
}
