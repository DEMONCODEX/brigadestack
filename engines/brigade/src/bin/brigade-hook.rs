//! Lightweight direct entry point for managed Claude Code hook events.

use std::process::ExitCode;

fn main() -> ExitCode {
    brigade_cli::hooks::entry::main_from_env()
}
