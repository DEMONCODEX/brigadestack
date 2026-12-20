//! `brigade node` CLI wiring over `brigade-fleet-client::node`.

use std::path::PathBuf;

use brigade_fleet_client::home::Env;
use brigade_fleet_client::node::ensure_identity;
use clap::Args;
use serde_json::json;

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty};

#[derive(Debug, Args)]
pub struct NodeArgs {
    /// Workspace directory whose `.brigade/node.toml` to show or initialize.
    #[arg(short = 't', long, default_value = ".", conflicts_with = "machine")]
    pub target: PathBuf,
    /// Show or initialize the per-user home machine identity (`BRIGADE_HOME`, default `~/.brigade`).
    #[arg(long, conflicts_with = "target")]
    pub machine: bool,
    /// Emit machine-readable JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &NodeArgs) -> CommandOutcome {
    let target = if args.machine {
        let env = Env::from_process();
        match env.home_identity_target() {
            Ok(path) => path,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        }
    } else {
        expand_user(&args.target)
    };

    let identity = match ensure_identity(&target) {
        Ok(id) => id,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };

    if args.json {
        let payload = json!({
            "node_id": identity.node_id,
            "hostname": identity.hostname,
            "roles": identity.roles,
            "platform": identity.platform,
            "short_id": identity.short_id(),
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let roles = if identity.roles.is_empty() {
        "(none)".to_string()
    } else {
        identity.roles.join(", ")
    };
    let text = [
        format!("node_id: {}", identity.node_id),
        format!("short_id: {}", identity.short_id()),
        format!("hostname: {}", identity.hostname),
        format!("platform: {}", identity.platform),
        format!("roles: {roles}"),
    ]
    .join("\n");
    CommandOutcome::ok(text)
}
