//! `brigade fleet` read-only CLI wiring over `brigade-fleet-client`.
//!
//! Implemented read-only subcommands: `status`, `claims` (list), `sessions`,
//! `nodes list`. Write operations and all other subcommands stay on the
//! explicit `NotPorted` path (exit 3).

use std::ffi::OsString;

use brigade_fleet_client::{Env, FleetClient, FleetError};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::{json_pretty, not_ported_subcommand};

#[derive(Debug, Args)]
pub struct FleetArgs {
    #[command(subcommand)]
    pub command: FleetCommand,
}

#[derive(Debug, Subcommand)]
pub enum FleetCommand {
    /// Show latest run state per node from the fleet hub.
    Status(FleetStatusArgs),
    /// List active repo claims held on the fleet hub.
    Claims(Box<FleetClaimsArgs>),
    /// Show interactive sessions from the fleet hub.
    Sessions(FleetSessionsArgs),
    /// Inspect enrolled fleet hub nodes.
    Nodes(FleetNodesArgs),
    /// Unported `fleet` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct FleetStatusArgs {
    /// Include terminal runs.
    #[arg(long)]
    pub all: bool,
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FleetClaimsArgs {
    /// Include expired claims.
    #[arg(long)]
    pub all: bool,
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    /// Acquire a claim for an external session (not ported yet).
    #[arg(long, value_name = "TARGET")]
    pub acquire: Option<String>,
    /// Renew a live claim (not ported yet).
    #[arg(long, value_name = "TARGET")]
    pub heartbeat: Option<String>,
    /// Release a hub claim (not ported yet).
    #[arg(long, value_name = "TARGET")]
    pub release: Option<String>,
    /// Treat --release TARGET as a workspace directory (not ported yet).
    #[arg(long)]
    pub path: bool,
    /// Force release even when another node or live lock holds it (not ported yet).
    #[arg(long)]
    pub force: bool,
    /// Owner node identity for --release (not ported yet).
    #[arg(long, value_name = "NODE_ID")]
    pub node: Option<String>,
    /// External holder token for --acquire/--heartbeat/--release (not ported yet).
    #[arg(long, value_name = "HOLDER")]
    pub holder: Option<String>,
    /// Terminal event outcome for --release --holder (not ported yet).
    #[arg(long, value_name = "OUTCOME")]
    pub outcome: Option<String>,
    /// Opaque harness label for --acquire/--outcome (not ported yet).
    #[arg(long)]
    pub harness: Option<String>,
    /// Opaque role label for --acquire/--outcome (not ported yet).
    #[arg(long)]
    pub role: Option<String>,
    /// Opaque job label for --acquire/--outcome (not ported yet).
    #[arg(long)]
    pub job: Option<String>,
    /// Opaque session label for --acquire/--outcome (not ported yet).
    #[arg(long)]
    pub session: Option<String>,
    /// Claim TTL in seconds for --acquire/--heartbeat (not ported yet).
    #[arg(long)]
    pub ttl: Option<i64>,
}

#[derive(Debug, Args)]
pub struct FleetSessionsArgs {
    /// Include ended and expired sessions.
    #[arg(long)]
    pub all: bool,
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    /// List read-only browser sessions (not ported yet).
    #[arg(long)]
    pub dashboard: bool,
    /// Revoke one browser session (not ported yet).
    #[arg(long, value_name = "SESSION_ID")]
    pub revoke: Option<String>,
    /// Dashboard page cursor (not ported yet).
    #[arg(long, value_name = "SESSION_ID")]
    pub after: Option<String>,
}

#[derive(Debug, Args)]
pub struct FleetNodesArgs {
    #[command(subcommand)]
    pub command: FleetNodesCommand,
}

#[derive(Debug, Subcommand)]
pub enum FleetNodesCommand {
    /// List enrolled nodes (revoked ones flagged).
    List(FleetNodesListArgs),
    /// Unported `fleet nodes` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct FleetNodesListArgs {
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &FleetArgs) -> CommandOutcome {
    match &args.command {
        FleetCommand::Status(a) => run_status(a),
        FleetCommand::Claims(a) => run_claims(a),
        FleetCommand::Sessions(a) => run_sessions(a),
        FleetCommand::Nodes(a) => match &a.command {
            FleetNodesCommand::List(list_args) => run_nodes_list(list_args),
            FleetNodesCommand::Unported(rest) => not_ported_subcommand("fleet nodes", rest),
        },
        FleetCommand::Unported(rest) => not_ported_subcommand("fleet", rest),
    }
}

fn with_client<T, F, Fut>(f: F) -> Result<T, CommandOutcome>
where
    F: FnOnce(FleetClient) -> Fut,
    Fut: std::future::Future<Output = Result<T, FleetError>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|err| CommandOutcome::err(1, format!("error: runtime init failed: {err}")))?;
    rt.block_on(async move {
        let env = Env::from_process();
        let client = FleetClient::from_env(&env)?;
        f(client).await
    })
    .map_err(|err| CommandOutcome::err(1, format!("error: {err}")))
}

fn safe_cell(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn str_field(row: &Value, key: &str) -> String {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(|| "-".to_string(), safe_cell)
}

fn render_table(headers: &[&str], rows: &[Vec<String>], empty_note: &str) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.len());
            }
        }
    }
    let mut lines = Vec::with_capacity(rows.len() + 2);
    let header_line = headers
        .iter()
        .enumerate()
        .map(|(i, h)| format!("{h:<width$}", width = widths[i]))
        .collect::<Vec<_>>()
        .join("  ");
    lines.push(header_line);
    for row in rows {
        let line = row
            .iter()
            .enumerate()
            .map(|(i, cell)| format!("{cell:<width$}", width = widths[i]))
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(line);
    }
    if rows.is_empty() {
        lines.push(empty_note.to_string());
    }
    lines.join("\n")
}

fn run_status(args: &FleetStatusArgs) -> CommandOutcome {
    let include_all = args.all;
    let (runs, preference) = match with_client(|client| async move {
        let runs = client.fetch_status(include_all).await?;
        let preference = client.fetch_run_preference().await.ok().unwrap_or_default();
        Ok((runs, preference))
    }) {
        Ok(res) => res,
        Err(out) => return out,
    };

    if args.json {
        let payload = json!({
            "preference": Value::Object(preference),
            "runs": runs,
            "warning": Value::Null,
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let headers = [
        "node",
        "repo",
        "run_id",
        "seat/harness",
        "state",
        "exit",
        "ts",
    ];
    let rows: Vec<Vec<String>> = runs
        .iter()
        .map(|row| {
            let node = str_field(row, "node_id");
            let node_short: String = node.chars().take(12).collect();
            let seat = [
                row.get("seat")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty()),
                row.get("harness")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty()),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("/");
            let seat_cell = if seat.is_empty() {
                "-".to_string()
            } else {
                safe_cell(&seat)
            };
            let exit_cell = match row.get("exit_status") {
                None | Some(Value::Null) => "-".to_string(),
                Some(v) => safe_cell(&v.to_string()),
            };
            vec![
                node_short,
                str_field(row, "repo"),
                str_field(row, "run_id"),
                seat_cell,
                str_field(row, "state"),
                exit_cell,
                str_field(row, "ts"),
            ]
        })
        .collect();
    CommandOutcome::ok(render_table(&headers, &rows, "(no active fleet runs)"))
}

fn run_claims(args: &FleetClaimsArgs) -> CommandOutcome {
    if args.acquire.is_some() {
        return CommandOutcome::not_ported("fleet claims --acquire");
    }
    if args.heartbeat.is_some() {
        return CommandOutcome::not_ported("fleet claims --heartbeat");
    }
    if args.release.is_some() {
        return CommandOutcome::not_ported("fleet claims --release");
    }
    if args.path || args.force || args.node.is_some() {
        return CommandOutcome::not_ported("fleet claims --release");
    }
    if args.holder.is_some()
        || args.outcome.is_some()
        || args.harness.is_some()
        || args.role.is_some()
        || args.job.is_some()
        || args.session.is_some()
        || args.ttl.is_some()
    {
        return CommandOutcome::not_ported("fleet claims --acquire");
    }
    let include_all = args.all;
    let claims = match with_client(|client| async move { client.fetch_claims(include_all).await }) {
        Ok(c) => c,
        Err(out) => return out,
    };

    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({ "claims": claims })));
    }

    let headers = [
        "target",
        "node",
        "conductor",
        "harness",
        "session",
        "acquired",
        "expires",
    ];
    let rows: Vec<Vec<String>> = claims
        .iter()
        .map(|claim| {
            let node = str_field(claim, "owner_node");
            let node_short: String = node.chars().take(12).collect();
            let mut expires = str_field(claim, "expires_at");
            if claim.get("expired").and_then(Value::as_bool) == Some(true) {
                expires.push_str(" (expired)");
            }
            vec![
                str_field(claim, "target"),
                node_short,
                str_field(claim, "owner_conductor"),
                str_field(claim, "harness"),
                str_field(claim, "session"),
                str_field(claim, "acquired_at"),
                expires,
            ]
        })
        .collect();
    CommandOutcome::ok(render_table(&headers, &rows, "(no active fleet claims)"))
}

fn run_sessions(args: &FleetSessionsArgs) -> CommandOutcome {
    if args.dashboard || args.revoke.is_some() || args.after.is_some() {
        return CommandOutcome::not_ported("fleet sessions --dashboard");
    }
    let include_all = args.all;
    let pages = match with_client(|client| async move { client.fetch_sessions(include_all).await })
    {
        Ok(p) => p,
        Err(out) => return out,
    };
    let unknown_note = if pages
        .first_page
        .get("nodes_unknown_error")
        .and_then(Value::as_bool)
        == Some(true)
    {
        Some("T3 sessions unknown: the hub could not read T3 observer health".to_string())
    } else {
        match pages.first_page.get("nodes_unknown") {
            Some(Value::Array(nodes)) if !nodes.is_empty() => {
                let names: Vec<String> = nodes
                    .iter()
                    .map(|n| safe_cell(n.as_str().unwrap_or("")))
                    .collect();
                Some(format!(
                    "T3 sessions unknown for: {} (observer not reporting; absent rows are not zero)",
                    names.join(", ")
                ))
            }
            _ => None,
        }
    };

    if args.json {
        return CommandOutcome {
            exit_code: 0,
            stdout: Some(json_pretty(&Value::Array(pages.rows))),
            stderr: unknown_note.map(|n| format!("warning: {n}")),
        };
    }

    let headers = [
        "NODE",
        "HARNESS",
        "SESSION",
        "REPO",
        "BRANCH",
        "DIRTY",
        "HEARTBEAT",
        "EXPIRES",
    ];
    let rows: Vec<Vec<String>> = pages
        .rows
        .iter()
        .map(|s| {
            let dirty_count = s
                .get("dirty_paths")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let dirty_cell = if s.get("dirty_truncated").and_then(Value::as_bool) == Some(true) {
                format!("{dirty_count}+")
            } else {
                dirty_count.to_string()
            };
            vec![
                str_field(s, "node_id"),
                str_field(s, "harness"),
                str_field(s, "session_id"),
                str_field(s, "repo_identity"),
                str_field(s, "branch"),
                dirty_cell,
                str_field(s, "heartbeat_at"),
                str_field(s, "expires_at"),
            ]
        })
        .collect();
    let mut out = render_table(&headers, &rows, "(no active fleet sessions)");
    if let Some(note) = unknown_note {
        out.push('\n');
        out.push_str(&note);
    }
    CommandOutcome::ok(out)
}

fn run_nodes_list(args: &FleetNodesListArgs) -> CommandOutcome {
    let nodes = match with_client(|client| async move { client.fetch_nodes().await }) {
        Ok(n) => n,
        Err(out) => return out,
    };

    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({ "nodes": nodes })));
    }

    let headers = ["node", "label", "created", "status"];
    let rows: Vec<Vec<String>> = nodes
        .iter()
        .map(|node| {
            let revoked = node
                .get("revoked_at")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let status = match revoked {
                Some(ts) => format!("revoked ({})", safe_cell(ts)),
                None => "active".to_string(),
            };
            vec![
                str_field(node, "node_id"),
                str_field(node, "label"),
                str_field(node, "created_at"),
                status,
            ]
        })
        .collect();
    CommandOutcome::ok(render_table(&headers, &rows, "(no enrolled fleet nodes)"))
}
