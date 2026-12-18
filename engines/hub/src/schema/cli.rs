//! `brigade-hub ensure-schema`: create, migrate, repair, or validate a hub
//! SQLite database offline using Rust's canonical v51 schema owner, without
//! binding a socket or starting the Python upstream.

use super::{
    ownership::{Ensured, ensure},
    supported_version,
};
use std::{ffi::OsString, path::PathBuf};

/// The first argument that selects this command instead of the server.
pub const COMMAND: &str = "ensure-schema";

#[derive(clap::Parser, Debug)]
#[command(
    name = "brigade-hub ensure-schema",
    about = "Create, migrate, repair, or validate a hub database offline using Rust's canonical v51 schema owner."
)]
struct Args {
    /// Path to the hub SQLite database file.
    #[arg(long, allow_hyphen_values = true)]
    db: PathBuf,
    /// Acceptance-only clock file for deterministic timestamps.
    #[arg(long, hide = true)]
    test_clock_file: Option<String>,
}

/// Run the command with `args` (the first is this command's name). Prints one
/// JSON line and returns exit code 0 on success, 1 on schema refusal/error,
/// and 2 on CLI usage error.
pub fn main(args: impl IntoIterator<Item = OsString>) -> i32 {
    use clap::Parser;
    let args = match Args::try_parse_from(args) {
        Ok(args) => args,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 };
        }
    };
    let shown = args.db.display().to_string();
    let supported = supported_version();
    let (code, line) = match ensure(&args.db, args.test_clock_file.as_deref()) {
        Ok(Ensured::Created) => (
            0,
            serde_json::json!({
                "ok": true,
                "db": shown,
                "action": "created",
                "user_version": supported,
            }),
        ),
        Ok(Ensured::Current) => (
            0,
            serde_json::json!({
                "ok": true,
                "db": shown,
                "action": "current",
                "user_version": supported,
            }),
        ),
        Ok(Ensured::Repaired) => (
            0,
            serde_json::json!({
                "ok": true,
                "db": shown,
                "action": "repaired",
                "user_version": supported,
            }),
        ),
        Ok(Ensured::Migrated(from)) => (
            0,
            serde_json::json!({
                "ok": true,
                "db": shown,
                "action": "migrated",
                "from_version": from,
                "user_version": supported,
            }),
        ),
        Err(error) => (
            1,
            serde_json::json!({
                "ok": false,
                "db": shown,
                "error": error,
            }),
        ),
    };
    println!("{line}");
    code
}
