//! `brigade` binary entry point. Owned by the single CLI integrator; see
//! `README.md`. Everything else lives in the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    brigade_cli::main_from_env()
}
