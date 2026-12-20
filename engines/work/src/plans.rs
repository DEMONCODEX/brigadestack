//! The plan-receipt start gate: a task whose plan receipt carries unresolved
//! decision checkpoints, or whose stamped receipt binding no longer matches the
//! receipt on disk, cannot be claimed.
//!
//! Only the read side is ported; writing plan receipts stays in Python.

use std::fs;

use sha2::{Digest, Sha256};

use crate::error::{ErrorKind, Result, WorkError};
use crate::json::{self, Map, Value, py_strip};
use crate::workspace::Workspace;

pub const PLAN_RECEIPT_SCHEMA: &str = "brigade.plan-receipt.v1";
pub const REASON_MALFORMED_PLAN_DECISIONS: &str = "malformed_plan_decisions";
pub const REASON_MISSING_PLAN_RECEIPT: &str = "missing_plan_receipt";
pub const REASON_CORRUPT_PLAN_RECEIPT: &str = "corrupt_plan_receipt";
pub const REASON_PLAN_RECEIPT_MISMATCH: &str = "plan_receipt_mismatch";
pub const REASON_UNRESOLVED_PLAN_DECISIONS: &str = "unresolved_plan_decisions";

const KIND: &str = "plan";

fn plan_error(reason: &str, message: impl Into<String>) -> WorkError {
    WorkError::new(ErrorKind::PlanDecision, reason, message, 2)
}

fn mismatch(message: &str) -> WorkError {
    plan_error(REASON_PLAN_RECEIPT_MISMATCH, message)
}

fn nonblank_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|text| !py_strip(text).is_empty())
}

struct Binding {
    task_id: String,
    digest: String,
    generation: Value,
}

/// `_task_plan_binding` for kind `plan`.
fn task_plan_binding(task: &Value) -> Result<Option<Binding>> {
    let Some(raw) = task.get("plan_receipt") else {
        return Ok(None);
    };
    if raw.as_object().is_none() {
        return Err(
            mismatch("task plan_receipt binding is malformed").with("field", "plan_receipt")
        );
    }
    let schema = raw.get("schema").cloned().unwrap_or(Value::Null);
    if schema.as_str() != Some(PLAN_RECEIPT_SCHEMA) {
        return Err(mismatch("task plan_receipt binding has an unknown schema")
            .with("schema", schema)
            .with("expected", PLAN_RECEIPT_SCHEMA));
    }
    let Some(task_id) = nonblank_str(raw.get("task_id")) else {
        return Err(
            mismatch("task plan_receipt binding is missing task_id").with("field", "task_id")
        );
    };
    let Some(kind) = nonblank_str(raw.get("kind")) else {
        return Err(mismatch("task plan_receipt binding is missing kind").with("field", "kind"));
    };
    if kind != KIND {
        return Ok(None);
    }
    let Some(digest) = nonblank_str(raw.get("digest")) else {
        return Err(mismatch("task plan_receipt binding is missing digest").with("field", "digest"));
    };
    let generation = raw.get("generation").cloned().unwrap_or(Value::Null);
    let valid = matches!(&generation, Value::Int(text) if !text.starts_with('-') && text != "0");
    if !valid {
        return Err(
            mismatch("task plan_receipt binding has an invalid generation")
                .with("field", "generation")
                .with("generation", generation),
        );
    }
    Ok(Some(Binding {
        task_id: task_id.to_string(),
        digest: digest.to_string(),
        generation,
    }))
}

/// `_load_plan_receipt`: a missing file is `None`; unreadable or non-object content fails closed.
fn load_plan_receipt(workspace: &Workspace, task_id: &str) -> Result<Option<Value>> {
    let path = workspace.plan_receipt_path(task_id, KIND);
    if !path.is_file() {
        return Ok(None);
    }
    let path_text = path.display().to_string();
    let corrupt = |error: String| {
        plan_error(
            REASON_CORRUPT_PLAN_RECEIPT,
            format!("plan receipt is corrupt or unreadable: {path_text}"),
        )
        .with("path", path_text.as_str())
        .with("error", error)
    };
    let bytes = fs::read(&path).map_err(|err| corrupt(err.to_string()))?;
    let value = json::parse_bytes(&bytes).map_err(|err| corrupt(err.to_string()))?;
    if value.as_object().is_none() {
        return Err(plan_error(
            REASON_CORRUPT_PLAN_RECEIPT,
            format!("plan receipt is corrupt (root must be an object): {path_text}"),
        )
        .with("path", path_text));
    }
    Ok(Some(value))
}

fn field(receipt: &Value, key: &str) -> Value {
    receipt.get(key).cloned().unwrap_or(Value::Null)
}

fn verify_identity(receipt: &Value, binding: &Binding, expected_task_id: &str) -> Result<()> {
    let schema = field(receipt, "schema");
    if schema.as_str() != Some(PLAN_RECEIPT_SCHEMA) {
        return Err(
            mismatch("plan receipt schema does not match the task binding")
                .with("receipt_schema", schema)
                .with("binding_schema", PLAN_RECEIPT_SCHEMA),
        );
    }
    let task_id = field(receipt, "task_id");
    if task_id.as_str() != Some(binding.task_id.as_str())
        || task_id.as_str() != Some(expected_task_id)
    {
        return Err(
            mismatch("plan receipt task_id does not match the task binding")
                .with("receipt_task_id", task_id)
                .with("binding_task_id", binding.task_id.as_str()),
        );
    }
    let kind = field(receipt, "kind");
    if kind.as_str() != Some(KIND) {
        return Err(
            mismatch("plan receipt kind does not match the task binding")
                .with("receipt_kind", kind)
                .with("binding_kind", KIND),
        );
    }
    let generation = field(receipt, "generation");
    if !generation.py_eq(&binding.generation) {
        return Err(
            mismatch("plan receipt generation does not match the task binding")
                .with("receipt_generation", generation)
                .with("binding_generation", binding.generation.clone()),
        );
    }
    Ok(())
}

/// `_plan_receipt_digest`: sha256 of the compact sorted-key identity payload.
pub fn plan_receipt_digest(
    task_id: &Value,
    kind: &Value,
    generation: &Value,
    decisions: &Value,
) -> String {
    let payload = json::object([
        ("schema", Value::str(PLAN_RECEIPT_SCHEMA)),
        ("task_id", task_id.clone()),
        ("kind", kind.clone()),
        ("generation", generation.clone()),
        ("decisions", decisions.clone()),
    ]);
    hex(&Sha256::digest(payload.to_compact().as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn verify_digest(receipt: &Value, binding: &Binding) -> Result<()> {
    let digest = plan_receipt_digest(
        &field(receipt, "task_id"),
        &field(receipt, "kind"),
        &field(receipt, "generation"),
        &field(receipt, "decisions"),
    );
    let stored_differs =
        matches!(receipt.get("digest"), Some(Value::Str(stored)) if *stored != digest);
    if digest != binding.digest || stored_differs {
        return Err(
            mismatch("plan receipt digest does not match the task binding")
                .with("expected_digest", binding.digest.as_str()),
        );
    }
    Ok(())
}

fn valid_decision_id(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && text.len() <= 64
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn stripped_field(raw: &Value, key: &str) -> String {
    raw.get(key)
        .and_then(Value::as_str)
        .map(py_strip)
        .unwrap_or("")
        .to_string()
}

/// One normalized decision checkpoint; returns its id and whether it is resolved.
fn normalize_decision(raw: &Value, index: usize) -> Result<Option<(String, bool)>> {
    let id = raw.get("id").and_then(Value::as_str).map(py_strip);
    let Some(id) = id.filter(|id| valid_decision_id(id)) else {
        return Ok(None);
    };
    let type_error =
        |name: &str, value: Option<&Value>, expected: &str, option_index: Option<usize>| {
            let mut details = Map::new();
            details.insert("field".into(), Value::str(name));
            details.insert(
                "value_type".into(),
                Value::str(value.map_or("NoneType", Value::py_type_name)),
            );
            if let Some(option_index) = option_index {
                details.insert("option_index".into(), option_index.into());
            }
            details.insert("index".into(), index.into());
            plan_error(
                REASON_MALFORMED_PLAN_DECISIONS,
                format!("plan receipt decisions[{index}] field '{name}' must be {expected}"),
            )
            .with_details(details)
        };
    const OPTIONS: &str = "a non-empty list of non-empty strings";
    if let Some(prompt) = raw.get("prompt") {
        if prompt.as_str().is_none() {
            return Err(type_error("prompt", Some(prompt), "a string", None));
        }
    }
    let options_raw = raw.get("options");
    let Some(options) = options_raw
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
    else {
        return Err(type_error("options", options_raw, OPTIONS, None));
    };
    let mut allowed: Vec<&str> = Vec::new();
    for (option_index, item) in options.iter().enumerate() {
        match item.as_str().map(py_strip).filter(|text| !text.is_empty()) {
            Some(text) => allowed.push(text),
            None => {
                return Err(type_error(
                    "options",
                    Some(item),
                    OPTIONS,
                    Some(option_index),
                ));
            }
        }
    }
    for name in [
        "selected",
        "rationale",
        "evidence_ref",
        "created_at",
        "resolved_at",
    ] {
        if let Some(value) = raw.get(name) {
            if !value.is_null() && value.as_str().is_none() {
                return Err(type_error(name, Some(value), "a string or null", None));
            }
        }
    }
    if let Some(status) = raw.get("status") {
        if status.as_str().is_none() {
            return Err(type_error("status", Some(status), "a string", None));
        }
    }
    let selected = stripped_field(raw, "selected");
    let resolved = !selected.is_empty()
        && !stripped_field(raw, "rationale").is_empty()
        && !stripped_field(raw, "evidence_ref").is_empty()
        && allowed.contains(&selected.as_str());
    Ok(Some((id.to_string(), resolved)))
}

/// `_normalize_decisions`, reduced to what the gate needs: ids of unresolved checkpoints.
fn unresolved_decisions(raw: Option<&Value>) -> Result<Vec<String>> {
    let raw = match raw {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(value) => value,
    };
    let Some(items) = raw.as_array() else {
        return Err(plan_error(
            REASON_MALFORMED_PLAN_DECISIONS,
            "plan receipt decisions must be a list when present",
        )
        .with("decisions_type", raw.py_type_name()));
    };
    let mut seen: Vec<String> = Vec::new();
    let mut unresolved: Vec<String> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if item.as_object().is_none() {
            return Err(plan_error(
                REASON_MALFORMED_PLAN_DECISIONS,
                format!("plan receipt decisions[{index}] must be an object"),
            )
            .with("index", index)
            .with("entry_type", item.py_type_name()));
        }
        let Some((id, resolved)) = normalize_decision(item, index)? else {
            return Err(plan_error(
                REASON_MALFORMED_PLAN_DECISIONS,
                format!("plan receipt decisions[{index}] has invalid or missing id"),
            )
            .with("index", index));
        };
        if seen.contains(&id) {
            return Err(plan_error(
                REASON_MALFORMED_PLAN_DECISIONS,
                format!("plan receipt decisions has duplicate id: {id}"),
            )
            .with("index", index)
            .with("decision_id", id));
        }
        if !resolved {
            unresolved.push(id.clone());
        }
        seen.push(id);
    }
    Ok(unresolved)
}

/// `_unresolved_plan_decisions`: ids of the task's unresolved decision
/// checkpoints. Errors when the receipt is corrupt, its decisions are
/// malformed, or it does not match the binding stamped on the task.
pub fn unresolved_plan_decisions(workspace: &Workspace, task: &Value) -> Result<Vec<String>> {
    let task_id = task
        .get("id")
        .map_or_else(|| "None".to_string(), Value::py_str);
    let binding = task_plan_binding(task)?;
    let receipt = load_plan_receipt(workspace, &task_id)?;
    let Some(receipt) = receipt else {
        return match binding {
            Some(_) => Err(plan_error(
                REASON_MISSING_PLAN_RECEIPT,
                format!("expected plan receipt is missing for task {task_id}"),
            )
            .with("task_id", task_id)
            .with("kind", KIND)),
            None => Ok(Vec::new()),
        };
    };
    if let Some(binding) = &binding {
        verify_identity(&receipt, binding, &task_id)?;
    }
    let unresolved = unresolved_decisions(receipt.get("decisions"))?;
    if let Some(binding) = &binding {
        verify_digest(&receipt, binding)?;
    }
    Ok(unresolved)
}

/// `_decision_gate_message`.
pub fn decision_gate_message(unresolved: &[String]) -> String {
    format!(
        "unresolved plan decision checkpoint(s) require selected option, rationale, and evidence_ref before dependent work begins: {}",
        unresolved.join(", ")
    )
}
