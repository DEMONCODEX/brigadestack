//! Command tree for the `brigade` binary.
//!
//! One variant per kept verb. A verb that is not ported takes its remaining
//! arguments verbatim, so `brigade <verb> ...` always reaches the "not ported
//! yet" error instead of a parse error about a subcommand tree that does not
//! exist. When a subsystem is ported, replace its [`Unported`] payload with
//! the real arguments.

use std::ffi::OsString;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "brigade",
    version,
    about = "BrigadeStack control plane (Rust CLI skeleton; verbs other than `version` are not ported yet)",
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Arguments of a verb with no Rust implementation yet. Accepted and ignored.
#[derive(Debug, Args)]
pub struct Unported {
    #[arg(
        value_name = "ARGS",
        trailing_var_arg = true,
        allow_hyphen_values = true,
        hide = true
    )]
    pub args: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Set up a workspace (not ported yet).
    Init(Unported),
    /// Check the installation and workspace health (not ported yet).
    Doctor(Unported),
    /// Show workspace status (not ported yet).
    Status(Unported),
    /// Print the version.
    Version,
    /// Operator workspace commands (not ported yet).
    Operator(Unported),
    /// Receipt commands (not ported yet).
    Receipts(Unported),
    /// Memory handoff commands (not ported yet).
    Handoff(Unported),
    /// Memory commands (not ported yet).
    Memory(Unported),
    /// Ingest handoffs into memory (not ported yet).
    Ingest(Unported),
    /// Work session and verification commands (not ported yet).
    Work(Unported),
    /// Outcome ledger commands (not ported yet).
    Outcome(Unported),
    /// Code graph commands (not ported yet).
    Code(Unported),
    /// Evidence ledger commands (not ported yet).
    Evidence(Unported),
    /// Fleet commands (not ported yet).
    Fleet(Unported),
    /// Fleet Hub commands (not ported yet).
    Hub(Unported),
    /// Node commands (not ported yet).
    Node(Unported),
    /// Content guard commands (not ported yet).
    Guard(Unported),
    /// Security scan commands (not ported yet).
    Security(Unported),
    /// Generate shell completions (not ported yet).
    Completions(Unported),
}

impl Command {
    /// Every verb, in help order.
    pub const NAMES: [&'static str; 19] = [
        "init",
        "doctor",
        "status",
        "version",
        "operator",
        "receipts",
        "handoff",
        "memory",
        "ingest",
        "work",
        "outcome",
        "code",
        "evidence",
        "fleet",
        "hub",
        "node",
        "guard",
        "security",
        "completions",
    ];

    /// The verb as typed on the command line.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Init(_) => "init",
            Self::Doctor(_) => "doctor",
            Self::Status(_) => "status",
            Self::Version => "version",
            Self::Operator(_) => "operator",
            Self::Receipts(_) => "receipts",
            Self::Handoff(_) => "handoff",
            Self::Memory(_) => "memory",
            Self::Ingest(_) => "ingest",
            Self::Work(_) => "work",
            Self::Outcome(_) => "outcome",
            Self::Code(_) => "code",
            Self::Evidence(_) => "evidence",
            Self::Fleet(_) => "fleet",
            Self::Hub(_) => "hub",
            Self::Node(_) => "node",
            Self::Guard(_) => "guard",
            Self::Security(_) => "security",
            Self::Completions(_) => "completions",
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn command_tree_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn command_tree_is_exactly_the_kept_verb_set() {
        let command = Cli::command();
        let verbs: Vec<&str> = command
            .get_subcommands()
            .map(|sub| sub.get_name())
            .collect();
        assert_eq!(verbs, Command::NAMES);
    }

    #[test]
    fn every_verb_parses_to_its_own_name() {
        for verb in Command::NAMES {
            let cli = Cli::try_parse_from(["brigade", verb]).unwrap();
            assert_eq!(cli.command.name(), verb);
        }
    }

    #[test]
    fn unported_verbs_accept_any_trailing_arguments() {
        let cli =
            Cli::try_parse_from(["brigade", "work", "verify", "run", "--target", "."]).unwrap();
        let Command::Work(rest) = cli.command else {
            panic!("expected work");
        };
        assert_eq!(rest.args, ["verify", "run", "--target", "."]);
    }
}
