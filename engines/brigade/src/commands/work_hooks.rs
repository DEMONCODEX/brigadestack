//! `brigade work hooks` CLI wiring (`install`, `update`, `status`, `uninstall`).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use crate::CommandOutcome;
use crate::hooks::install::{
    HooksScope, RecallAudienceChoice, hooks_install, hooks_status, hooks_uninstall, hooks_update,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ScopeArg {
    Project,
    User,
}

impl From<ScopeArg> for HooksScope {
    fn from(value: ScopeArg) -> Self {
        match value {
            ScopeArg::Project => Self::Project,
            ScopeArg::User => Self::User,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RecallAudienceArg {
    Local,
    Connector,
}

impl From<RecallAudienceArg> for RecallAudienceChoice {
    fn from(value: RecallAudienceArg) -> Self {
        match value {
            RecallAudienceArg::Local => Self::Local,
            RecallAudienceArg::Connector => Self::Connector,
        }
    }
}

#[derive(Debug, Args)]
pub struct WorkHooksArgs {
    #[command(subcommand)]
    pub command: WorkHooksCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkHooksCommand {
    /// Install the managed Claude work-loop hooks.
    Install(WorkHooksInstallArgs),
    /// Update the managed Claude work-loop hooks.
    Update(WorkHooksInstallArgs),
    /// Show status of the managed Claude work-loop hooks.
    Status(WorkHooksStatusArgs),
    /// Uninstall the managed Claude work-loop hooks.
    Uninstall(WorkHooksUninstallArgs),
}

#[derive(Debug, Args)]
pub struct WorkHooksInstallArgs {
    /// Repo to update or inspect. With --scope user, a wired workspace pins hook-run --target; omit (or pass .) for multi-repo mode.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Install into the repo (.claude/settings.json) or Claude user home (~/.claude).
    #[arg(long, value_enum, default_value_t = ScopeArg::Project)]
    pub scope: ScopeArg,
    /// Memory recall audience on this host (`local` or `connector`).
    #[arg(long = "recall-audience", value_enum)]
    pub recall_audience: Option<RecallAudienceArg>,
}

#[derive(Debug, Args)]
pub struct WorkHooksStatusArgs {
    /// Repo to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Inspect the repo (.claude/settings.json) or Claude user home (~/.claude).
    #[arg(long, value_enum, default_value_t = ScopeArg::Project)]
    pub scope: ScopeArg,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkHooksUninstallArgs {
    /// Repo to uninstall from.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Uninstall from the repo (.claude/settings.json) or Claude user home (~/.claude).
    #[arg(long, value_enum, default_value_t = ScopeArg::Project)]
    pub scope: ScopeArg,
}

pub fn dispatch(args: &WorkHooksArgs) -> CommandOutcome {
    match &args.command {
        WorkHooksCommand::Install(a) => {
            hooks_install(&a.target, a.scope.into(), a.recall_audience.map(Into::into))
        }
        WorkHooksCommand::Update(a) => {
            hooks_update(&a.target, a.scope.into(), a.recall_audience.map(Into::into))
        }
        WorkHooksCommand::Status(a) => hooks_status(&a.target, a.scope.into(), a.json),
        WorkHooksCommand::Uninstall(a) => hooks_uninstall(&a.target, a.scope.into()),
    }
}
