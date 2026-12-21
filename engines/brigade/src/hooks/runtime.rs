//! Dispatch boundary for Claude hook runtime handlers.
//!
//! SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, PostToolUseFailure,
//! PreCompact, Stop, PostModelSwitch, and SessionEnd runtime handlers over the
//! Rust memory/work/verify crates are the next migration slice and fail
//! explicitly with [`EXIT_NOT_PORTED`] (3) here.

use std::path::Path;

use crate::CommandOutcome;
use crate::hooks::package::is_managed_event;

/// Route a validated hook-run invocation to the runtime handler for `event`.
///
/// Until the runtime slice lands, valid events return explicit `NotPorted` (exit 3)
/// rather than faking a no-op success.
pub fn hook_run(event: &str, _package: &str, _target: Option<&Path>) -> CommandOutcome {
    if !is_managed_event(event) {
        return CommandOutcome::err(
            2,
            format!("brigade work hook-run: error: invalid hook event: {event}"),
        );
    }
    CommandOutcome::not_ported("work hook-run")
}
