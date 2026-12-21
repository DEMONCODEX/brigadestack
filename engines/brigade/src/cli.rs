//! Command tree for the `brigade` binary.
//!
//! One variant per kept verb. A verb that is not ported takes its remaining
//! arguments verbatim, so `brigade <verb> ...` always reaches the "not ported
//! yet" error instead of a parse error about a subcommand tree that does not
//! exist. Partially ported verbs (`work`, `outcome`, `memory`, `handoff`,
//! `fleet`) expose their ported subcommands and route unknown subcommands to
//! the same `NotPorted` error via `#[command(external_subcommand)]`.

use std::ffi::OsString;

use clap::{Args, Parser, Subcommand};

use crate::commands::{
    fleet::FleetArgs, handoff::HandoffArgs, memory::MemoryArgs, node::NodeArgs,
    outcome::OutcomeArgs, work::WorkArgs,
};

#[derive(Debug, Parser)]
#[command(
    name = "brigade",
    version,
    about = "BrigadeStack control plane (Rust CLI; work, outcome, memory, handoff, node, fleet wired)"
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
    /// Draft, lint and inspect memory handoffs.
    Handoff(HandoffArgs),
    /// Search and recall local memory cards.
    Memory(MemoryArgs),
    /// Ingest handoffs into memory (not ported yet).
    Ingest(Unported),
    /// Inspect and manage daily Brigade work tasks, claims and briefs.
    Work(WorkArgs),
    /// Inspect the verified outcome ledger.
    Outcome(OutcomeArgs),
    /// Code graph commands (not ported yet).
    Code(Unported),
    /// Evidence ledger commands (not ported yet).
    Evidence(Unported),
    /// Inspect Fleet Hub runs, claims, sessions and enrolled nodes.
    Fleet(FleetArgs),
    /// Fleet Hub commands (not ported yet).
    Hub(Unported),
    /// Show or initialize this machine's Brigade node identity.
    Node(NodeArgs),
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

    /// Verbs that remain completely unported (every invocation exits with `EXIT_NOT_PORTED`).
    pub const UNPORTED_NAMES: [&'static str; 12] = [
        "init",
        "doctor",
        "status",
        "operator",
        "receipts",
        "ingest",
        "code",
        "evidence",
        "hub",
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
    use crate::commands::work::WorkCommand;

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
    fn unported_and_standalone_verbs_parse_to_their_own_name() {
        for verb in Command::UNPORTED_NAMES
            .into_iter()
            .chain(["version", "node"])
        {
            let cli = Cli::try_parse_from(["brigade", verb]).unwrap();
            assert_eq!(cli.command.name(), verb);
        }
    }

    #[test]
    fn unported_verbs_accept_any_trailing_arguments() {
        let cli = Cli::try_parse_from(["brigade", "doctor", "--target", ".", "--json"]).unwrap();
        let Command::Doctor(rest) = cli.command else {
            panic!("expected doctor");
        };
        assert_eq!(rest.args, ["--target", ".", "--json"]);
    }

    #[test]
    fn partially_ported_verbs_route_unknown_subcommands_to_unported() {
        use crate::commands::work_verify::WorkVerifyCommand;

        let cli =
            Cli::try_parse_from(["brigade", "work", "verify", "plan", "--target", "."]).unwrap();
        let Command::Work(work_args) = cli.command else {
            panic!("expected work");
        };
        let WorkCommand::Verify(verify_args) = work_args.command else {
            panic!("expected work verify");
        };
        let WorkVerifyCommand::Unported(rest) = verify_args.command else {
            panic!("expected unported work verify subcommand");
        };
        assert_eq!(rest, ["plan", "--target", "."]);

        let cli = Cli::try_parse_from(["brigade", "work", "closeout", "--target", "."]).unwrap();
        let Command::Work(work_args) = cli.command else {
            panic!("expected work");
        };
        let WorkCommand::Unported(rest) = work_args.command else {
            panic!("expected unported work subcommand");
        };
        assert_eq!(rest, ["closeout", "--target", "."]);
    }
}
