"""``brigade.proof_receipt.v1`` storage, digest/HMAC sealing, and freshness.

A proof receipt records one checker run at
`.brigade/proof/runs/<run-id>/receipt.json` written as canonical JSON
(indent 2, sorted keys, trailing newline, via ``localio.write_json``). This
module owns the envelope: schema constants, construction, the ``digests``
block (log SHA-256 map plus ``receipt_sha256`` over the payload excluding
``digests``, with an optional local HMAC signature from ``receipt_signing``),
fail-closed load/validation, strict freshness/invalidation evaluation against
the live policy/spec/build-config/impl digests and Git identity, and
list/latest helpers.

Checker-specific fields (harness, bounds, stubs, commands, ...) and the
current digests/git values are supplied by the caller as plain dicts, so no
policy module is imported here; the proof policy loader computes those values
and passes them in.
"""

from __future__ import annotations

import hmac
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .. import localio, receipt_schema, receipt_signing

SCHEMA = "brigade.proof_receipt.v1"
SCHEMA_VERSION = 1
RECEIPT_NAME = "receipt.json"
RUNS_ROOT = Path(".brigade") / "proof" / "runs"

# The six values a stored receipt must match against the live repository for
# `brigade proof gate` to consider it fresh (epic receipt invalidation rule).
DIGEST_INPUT_KEYS = ("policy_digest", "spec_digest", "build_config_digest", "impl_digest")
GIT_FRESHNESS_KEYS = ("head", "tree_fingerprint")
GIT_OPTIONAL_KEYS = ("branch", "baseline_commit", "changes_patch_sha256", "dirty_paths")

TRUST_BOUNDARIES = ("bounded_code", "abstract_model", "deductive_code", "verified_binary")
DEFAULT_TRUST_BOUNDARY = "bounded_code"
HARNESS_RESULTS = ("successful", "failed", "undetermined")
STATUSES = (
    "PROVED",
    "UNPROVED",
    "TIMEOUT",
    "POLICY_VIOLATION",
    "SPEC_CHALLENGE",
    "SANITY_PASS",
    "SANITY_FAIL",
)
RECEIPT_KINDS = ("check", "challenge", "sanity")
SANITY_CHECK_STATUSES = ("pass", "fail")
SANITY_BODY_BREAK_STATUSES = ("pass", "fail", "skipped")

_RUN_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_SHA256_VALUE_RE = re.compile(r"sha256:[0-9a-f]{64}")

# Optional list fields that must be empty when present: a non-empty entry
# forces `POLICY_VIOLATION`, so it can never appear on a loadable envelope.
_ENFORCEMENT_LIST_FIELDS = (
    "failed_checks",
    "counterexamples",
    "disallowed_bounds",
    "disallowed_stubs",
    "disallowed_assumptions",
    "disallowed_axioms",
    "disallowed_flags",
    "impl_backdoor_findings",
    "missing_targets",
    "spec_lock_violations",
    "build_config_violations",
    "policy_violations",
    "sanity_failures",
)

_DIGEST_INPUT_KEY_SET = frozenset(DIGEST_INPUT_KEYS)


class ProofReceiptError(ValueError):
    """Fail-closed validation or unreadable proof receipt."""


def _check_run_id(run_id: object) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        raise ProofReceiptError(f"invalid proof run id: {run_id!r}")
    return run_id


def runs_root(target: Path) -> Path:
    """Directory holding every proof run under target."""
    return target / RUNS_ROOT


def run_dir(target: Path, run_id: str) -> Path:
    """Directory for one proof run; run ids are single safe path segments."""
    return runs_root(target) / _check_run_id(run_id)


def receipt_path(target: Path, run_id: str) -> Path:
    """Path of the receipt.json for run_id under target."""
    return run_dir(target, run_id) / RECEIPT_NAME


def _require_str(container: Mapping[str, Any], key: str, where: str) -> str:
    value = container.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ProofReceiptError(f"{where}.{key} must be a non-empty string")
    return value


def _check_enforcement_lists(payload: dict[str, Any]) -> None:
    """Validate list shapes; PROVED/SANITY_PASS envelopes must have zero findings."""
    status = payload.get("status")
    is_proved = status == "PROVED"
    is_sanity_pass = status == "SANITY_PASS"
    for field in _ENFORCEMENT_LIST_FIELDS:
        if field not in payload:
            continue
        value = payload[field]
        if not isinstance(value, list):
            raise ProofReceiptError(f"proof receipt {field} must be an array")
        if field == "sanity_failures" and not all(isinstance(item, str) for item in value):
            raise ProofReceiptError("proof receipt sanity_failures entries must be strings")
        if is_proved and value:
            raise ProofReceiptError(f"proof receipt {field} must be empty when status is PROVED")
        if is_sanity_pass and value:
            if field == "sanity_failures":
                raise ProofReceiptError("proof receipt sanity_failures must be empty when status is SANITY_PASS")
            raise ProofReceiptError(f"proof receipt {field} must be empty when status is SANITY_PASS")
    if "checks_summary" in payload:
        checks_summary = payload["checks_summary"]
        if not isinstance(checks_summary, dict):
            raise ProofReceiptError("proof receipt checks_summary must be an object")
        unreachable = checks_summary.get("unreachable")
        if is_proved and unreachable not in (None, 0):
            raise ProofReceiptError("proof receipt checks_summary.unreachable must be 0 when status is PROVED")


def _check_sanity_fields(payload: dict[str, Any]) -> None:
    """Validate optional receipt_kind and sanity payload invariants."""
    status = payload.get("status")
    if "receipt_kind" in payload and payload["receipt_kind"] is not None:
        kind = payload["receipt_kind"]
        if not isinstance(kind, str) or kind not in RECEIPT_KINDS:
            raise ProofReceiptError(f"unsupported proof receipt receipt_kind: {kind!r}")
        if status in ("SANITY_PASS", "SANITY_FAIL") and kind != "sanity":
            raise ProofReceiptError(f"status {status} requires receipt_kind 'sanity', got {kind!r}")
    has_sanity = "sanity" in payload
    if status == "SANITY_PASS" and not has_sanity:
        raise ProofReceiptError("status SANITY_PASS requires sanity object")
    if not has_sanity:
        return
    sanity = payload["sanity"]
    if not isinstance(sanity, dict):
        raise ProofReceiptError("proof receipt sanity must be an object")
    for bool_key in ("isolated_workspace", "real_repo_tree_unchanged"):
        if bool_key in sanity and not isinstance(sanity[bool_key], bool):
            raise ProofReceiptError(f"proof receipt sanity.{bool_key} must be a boolean")
    if "isolation_mode" in sanity and (
        not isinstance(sanity["isolation_mode"], str) or not sanity["isolation_mode"].strip()
    ):
        raise ProofReceiptError("proof receipt sanity.isolation_mode must be a non-empty string")
    for sub_key, allowed in (
        ("reachability", SANITY_CHECK_STATUSES),
        ("false_control", SANITY_BODY_BREAK_STATUSES),
        ("body_break", SANITY_BODY_BREAK_STATUSES),
    ):
        if sub_key not in sanity:
            continue
        sub = sanity[sub_key]
        if not isinstance(sub, dict):
            raise ProofReceiptError(f"proof receipt sanity.{sub_key} must be an object")
        if "status" in sub and sub["status"] not in allowed:
            raise ProofReceiptError(f"unsupported proof receipt sanity.{sub_key}.status: {sub['status']!r}")
    if status == "SANITY_PASS":
        if sanity.get("isolated_workspace") is not True:
            raise ProofReceiptError("status SANITY_PASS requires sanity.isolated_workspace to be true")
        if sanity.get("real_repo_tree_unchanged") is not True:
            raise ProofReceiptError("status SANITY_PASS requires sanity.real_repo_tree_unchanged to be true")
        reach = sanity.get("reachability")
        if not isinstance(reach, dict) or reach.get("status") != "pass":
            raise ProofReceiptError("status SANITY_PASS requires sanity.reachability.status 'pass'")
        false_control = sanity.get("false_control")
        if not isinstance(false_control, dict) or false_control.get("status") not in ("pass", "skipped"):
            raise ProofReceiptError("status SANITY_PASS requires sanity.false_control.status 'pass' or 'skipped'")
        body_break = sanity.get("body_break")
        if not isinstance(body_break, dict) or body_break.get("status") not in ("pass", "skipped"):
            raise ProofReceiptError("status SANITY_PASS requires sanity.body_break.status 'pass' or 'skipped'")


def _check_git_value(value: Any, key: str) -> None:
    if key == "branch":
        if value is not None and not isinstance(value, str):
            raise ProofReceiptError("proof receipt git.branch must be a string or null")
    elif key == "baseline_commit":
        if value is not None and not isinstance(value, str):
            raise ProofReceiptError("proof receipt git.baseline_commit must be a string or null")
    elif key == "changes_patch_sha256":
        if value is not None and (not isinstance(value, str) or not _SHA256_VALUE_RE.fullmatch(value)):
            raise ProofReceiptError(
                "proof receipt git.changes_patch_sha256 must be a sha256:<hex> digest string or null"
            )
    elif key == "dirty_paths":
        if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
            raise ProofReceiptError("proof receipt git.dirty_paths must be an array of non-empty strings")


def _require_sealed_digests(payload: dict[str, Any]) -> None:
    if "digests" not in payload:
        raise ProofReceiptError("proof receipt digests block is required for sealed receipts")
    digests = payload["digests"]
    if not isinstance(digests, dict):
        raise ProofReceiptError("proof receipt digests must be an object")
    if digests.get("algorithm") != "sha256":
        raise ProofReceiptError("proof receipt digests.algorithm must be 'sha256'")
    recorded = digests.get("receipt_sha256")
    if not isinstance(recorded, str) or not recorded:
        raise ProofReceiptError("proof receipt digests.receipt_sha256 must be a non-empty string")
    logs = digests.get("logs")
    if not isinstance(logs, dict):
        raise ProofReceiptError("proof receipt digests.logs must be an object")
    for name, digest in logs.items():
        if not isinstance(name, str) or not name:
            raise ProofReceiptError("proof receipt digests.logs keys must be non-empty strings")
        if not isinstance(digest, str) or not digest:
            raise ProofReceiptError(f"proof receipt digests.logs[{name!r}] must be a non-empty string")
    signature = digests.get("signature")
    key_id = digests.get("key_id")
    if (signature is None) != (key_id is None):
        raise ProofReceiptError("proof receipt signature and key_id must be set together")
    if signature is not None and (not isinstance(signature, str) or not signature):
        raise ProofReceiptError("proof receipt digests.signature must be a non-empty string")
    if key_id is not None and (not isinstance(key_id, str) or not key_id):
        raise ProofReceiptError("proof receipt digests.key_id must be a non-empty string")


def _verify_sealed_receipt_digest(payload: dict[str, Any]) -> None:
    recorded = payload["digests"]["receipt_sha256"]
    recomputed = localio.canonical_json_digest(payload, exclude_keys={"digests"})
    if recorded != recomputed:
        raise ProofReceiptError("proof receipt receipt_sha256 does not match the canonical payload")


def validate(payload: Any, *, sealed: bool = False) -> dict[str, Any]:
    """Fail-closed envelope validation; return payload when it is a valid receipt.

    With ``sealed=True`` the ``digests`` block is required and its
    ``receipt_sha256`` must match the canonical payload. Log files on disk and
    the HMAC signature are verified separately (they need the target).
    """
    if not isinstance(payload, dict):
        raise ProofReceiptError("proof receipt JSON is not an object")
    if payload.get("schema") != SCHEMA:
        raise ProofReceiptError(f"unexpected proof receipt schema: {payload.get('schema')!r}")
    version = payload.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int) or version != SCHEMA_VERSION:
        raise ProofReceiptError(f"unsupported proof receipt schema_version: {version!r}")
    _check_run_id(payload.get("run_id"))
    _require_str(payload, "target_id", "proof receipt")
    if payload.get("status") not in STATUSES:
        raise ProofReceiptError(f"unsupported proof receipt status: {payload.get('status')!r}")
    _require_str(payload, "started_at", "proof receipt")
    _require_str(payload, "completed_at", "proof receipt")
    trust_boundary = _require_str(payload, "trust_boundary", "proof receipt")
    if trust_boundary not in TRUST_BOUNDARIES:
        raise ProofReceiptError(f"unsupported trust_boundary: {trust_boundary!r}")
    harness_result = payload.get("harness_result")
    if harness_result is not None and harness_result not in HARNESS_RESULTS:
        raise ProofReceiptError(f"unsupported harness_result: {harness_result!r}")
    if payload["status"] == "PROVED":
        if harness_result != "successful":
            raise ProofReceiptError(f"status PROVED requires harness_result 'successful', got {harness_result!r}")
        checks_summary = payload.get("checks_summary")
        if not isinstance(checks_summary, dict):
            raise ProofReceiptError("status PROVED requires checks_summary object")
        total = checks_summary.get("total")
        if not isinstance(total, int) or isinstance(total, bool) or total <= 0:
            raise ProofReceiptError("status PROVED requires checks_summary.total > 0")
        for key in ("failed", "unreachable", "undetermined"):
            if checks_summary.get(key, 0) != 0:
                raise ProofReceiptError(f"status PROVED requires checks_summary.{key} == 0")
    _check_enforcement_lists(payload)
    _check_sanity_fields(payload)
    digests_input = payload.get("digests_input")
    if not isinstance(digests_input, dict):
        raise ProofReceiptError("proof receipt digests_input must be an object")
    if set(digests_input) != _DIGEST_INPUT_KEY_SET:
        raise ProofReceiptError(f"proof receipt digests_input keys must be exactly {list(DIGEST_INPUT_KEYS)}")
    for key in DIGEST_INPUT_KEYS:
        value = digests_input[key]
        if not isinstance(value, str) or not _SHA256_VALUE_RE.fullmatch(value):
            raise ProofReceiptError(f"digests_input.{key} must be a sha256:<hex> digest string")
    git = payload.get("git")
    if not isinstance(git, dict):
        raise ProofReceiptError("proof receipt git must be an object")
    for key in GIT_FRESHNESS_KEYS:
        _require_str(git, key, "proof receipt git")
    for key in GIT_OPTIONAL_KEYS:
        if key in git and git[key] is not None:
            _check_git_value(git[key], key)
    if sealed:
        _require_sealed_digests(payload)
        _verify_sealed_receipt_digest(payload)
    return payload


def _timestamp() -> str:
    return localio.utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def build_receipt(
    payload: Mapping[str, Any],
    *,
    run_id: str,
    target_id: str,
    status: str,
    digests_input: Mapping[str, Any],
    git: Mapping[str, Any],
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Stamp the ``brigade.proof_receipt.v1`` envelope onto caller content.

    The caller supplies checker-specific fields; this stamps schema identity,
    run/target/status, the recorded digests and git binding, default
    timestamps, the default ``bounded_code`` trust boundary, and the optional
    ``producer_run_id`` from ``BRIGADE_RUN_ID`` (or ``environ``).

    The returned receipt is envelope-valid only (pre-seal): the ``digests``
    block is added by :func:`seal` when writing.
    """
    doc: dict[str, Any] = dict(payload)
    doc["schema"] = SCHEMA
    doc["schema_version"] = SCHEMA_VERSION
    doc["run_id"] = run_id
    doc["target_id"] = target_id
    doc["status"] = status
    doc.setdefault("started_at", _timestamp())
    doc.setdefault("completed_at", _timestamp())
    doc.setdefault("trust_boundary", DEFAULT_TRUST_BOUNDARY)
    doc["digests_input"] = dict(digests_input)
    doc["git"] = dict(git)
    receipt_schema.stamp_optional_producer_run_id(doc, environ=environ)
    return validate(doc)


def _iter_sealed_log_paths(directory: Path) -> list[Path]:
    """Return sorted sealed artifact paths (``*.log`` and ``audit.lean``) under directory."""
    if not directory.is_dir():
        return []
    found: dict[str, Path] = {}
    for pattern in ("*.log", "audit.lean"):
        for path in directory.rglob(pattern):
            rel = path.relative_to(directory).as_posix()
            found[rel] = path
    return [found[key] for key in sorted(found)]


def collect_log_digests(directory: Path) -> dict[str, str]:
    """SHA-256 every ``*.log`` file (and ``audit.lean``) under directory, keyed by relative POSIX path."""
    digests: dict[str, str] = {}
    for path in _iter_sealed_log_paths(directory):
        if path.is_file():
            digests[path.relative_to(directory).as_posix()] = localio.file_sha256(path)
    return digests


def seal(payload: dict[str, Any], *, target: Path) -> dict[str, Any]:
    """Seal ``digests`` (log map, receipt_sha256, optional HMAC) onto payload in place.

    ``receipt_sha256`` hashes the canonical payload excluding the top-level
    ``digests`` key, so any later field edit invalidates it. When a local
    receipt signing key exists under target, the digest is HMAC-signed and
    tagged with its ``key_id``.
    """
    run_id = _check_run_id(payload.get("run_id"))
    directory = run_dir(target, run_id)
    payload["digests"] = {
        "algorithm": "sha256",
        "logs": collect_log_digests(directory),
        "receipt_sha256": localio.canonical_json_digest(payload, exclude_keys={"digests"}),
    }
    signing_key = receipt_signing.load_key(target)
    if signing_key is not None:
        key, key_id = signing_key
        payload["digests"]["signature"] = receipt_signing.sign(payload["digests"]["receipt_sha256"], key)
        payload["digests"]["key_id"] = key_id
    return payload


def write_receipt(target: Path, payload: Mapping[str, Any]) -> Path:
    """Validate, seal, fully validate, and write payload to the receipt path."""
    doc = dict(payload)
    validate(doc)
    directory = run_dir(target, doc["run_id"])
    directory.mkdir(parents=True, exist_ok=True)
    seal(doc, target=target)
    validate(doc, sealed=True)
    _verify_sealed_integrity(doc, target=target)
    path = directory / RECEIPT_NAME
    localio.write_json(path, doc)
    return path


def _verify_sealed_integrity(payload: Mapping[str, Any], *, target: Path) -> None:
    """Verify log hashes on disk and the optional HMAC signature."""
    run_dir_path = run_dir(target, payload["run_id"])
    logs = payload["digests"]["logs"]
    actual: dict[str, str] = {}
    for path in _iter_sealed_log_paths(run_dir_path):
        if path.is_symlink():
            raise ProofReceiptError(f"log path is a symlink: {path}")
        if path.is_file():
            actual[path.relative_to(run_dir_path).as_posix()] = localio.file_sha256(path)
    if actual != logs:
        raise ProofReceiptError("proof receipt digests.logs does not match the log files on disk")
    signature = payload["digests"].get("signature")
    key_id = payload["digests"].get("key_id")
    if signature is None and key_id is None:
        if receipt_signing.load_key(target) is not None:
            raise ProofReceiptError("proof receipt is unsigned but a local receipt signing key is configured")
        return
    if not isinstance(signature, str) or not signature or not isinstance(key_id, str) or not key_id:
        raise ProofReceiptError("proof receipt signature/key_id are malformed")
    try:
        loaded = receipt_signing.load_key(target)
    except (OSError, ValueError) as exc:
        raise ProofReceiptError(f"local receipt signing key unavailable: {exc}") from exc
    if loaded is None:
        raise ProofReceiptError("proof receipt is signed but no local receipt signing key is configured")
    key, local_key_id = loaded
    if local_key_id != key_id:
        raise ProofReceiptError(f"proof receipt key_id {key_id!r} does not match local key {local_key_id!r}")
    receipt_digest = payload["digests"]["receipt_sha256"]
    expected_signature = receipt_signing.sign(receipt_digest, key)
    if not hmac.compare_digest(signature, expected_signature):
        raise ProofReceiptError("proof receipt signature does not match the local key")


def load_receipt(target: Path, run_id: str) -> dict[str, Any]:
    """Read and strictly validate the receipt for run_id; raise ProofReceiptError on any problem."""
    path = receipt_path(target, run_id)
    if path.is_symlink():
        raise ProofReceiptError(f"proof receipt is a symlink: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProofReceiptError(f"proof receipt unreadable: {path}: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProofReceiptError(f"proof receipt is not valid JSON: {path}") from exc
    payload = validate(payload, sealed=True)
    if payload.get("run_id") != run_id:
        raise ProofReceiptError(f"proof receipt run_id {payload.get('run_id')!r} does not match directory {run_id!r}")
    _verify_sealed_integrity(payload, target=target)
    return payload


def _same_value(recorded: object, current: object) -> bool:
    return isinstance(recorded, str) and bool(recorded) and recorded == current


def _receipt_digest_matches(payload: Mapping[str, Any]) -> bool:
    digests = payload.get("digests")
    recorded = digests.get("receipt_sha256") if isinstance(digests, Mapping) else None
    if not isinstance(recorded, str) or not recorded:
        return False
    recomputed = localio.canonical_json_digest(dict(payload), exclude_keys={"digests"})
    return recorded == recomputed


def evaluate_freshness(
    payload: Mapping[str, Any],
    *,
    current_digests: Mapping[str, Any],
    current_git: Mapping[str, Any],
    target: Path | None = None,
) -> dict[str, Any]:
    """Strict freshness/invalidation evaluation against the live repository state.

    Returns ``{"fresh": bool, "stale_fields": [...]}``. Each recorded value
    must be a non-empty string exactly equal to its current counterpart, and
    the receipt's own ``digests.receipt_sha256`` must still match the canonical
    payload, so an edited field reads as stale. Fail closed: a missing or
    uncomputable current value counts as stale. When ``target`` is given, the
    receipt's log files on disk and its HMAC signature are also verified; a
    problem there marks the receipt not fresh.
    """
    stale: list[str] = []
    recorded_digests = payload.get("digests_input")
    for key in DIGEST_INPUT_KEYS:
        recorded = recorded_digests.get(key) if isinstance(recorded_digests, Mapping) else None
        if not _same_value(recorded, current_digests.get(key)):
            stale.append(f"digests_input.{key}")
    recorded_git = payload.get("git")
    for key in GIT_FRESHNESS_KEYS:
        recorded = recorded_git.get(key) if isinstance(recorded_git, Mapping) else None
        if not _same_value(recorded, current_git.get(key)):
            stale.append(f"git.{key}")
    if not _receipt_digest_matches(payload):
        stale.append("digests.receipt_sha256")
    if target is not None:
        try:
            _verify_sealed_integrity(payload, target=target)
        except ProofReceiptError:
            stale.append("digests.integrity")
    return {"fresh": not stale, "stale_fields": stale}


def is_fresh(
    payload: Mapping[str, Any],
    *,
    current_digests: Mapping[str, Any],
    current_git: Mapping[str, Any],
    target: Path | None = None,
) -> bool:
    """Boolean wrapper over evaluate_freshness."""
    result = evaluate_freshness(
        payload,
        current_digests=current_digests,
        current_git=current_git,
        target=target,
    )
    return bool(result["fresh"])


def list_receipt_paths(target: Path) -> list[Path]:
    """Sorted receipt.json paths under ``.brigade/proof/runs/*/`` (empty when absent)."""
    root = runs_root(target)
    if not root.is_dir():
        return []
    return sorted(root.glob(f"*/{RECEIPT_NAME}"))


def list_run_ids(target: Path) -> list[str]:
    """Sorted run ids that have a receipt.json under target."""
    return [path.parent.name for path in list_receipt_paths(target)]


def _read_lenient(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _sort_key(payload: Mapping[str, Any], path: Path) -> tuple[str, str]:
    for key in ("started_at", "completed_at", "finished_at", "created_at"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value, path.parent.name
    # Undated receipts sort oldest so a corrupt/undated receipt never wins.
    return "0000", path.parent.name


def _receipt_sort_key(path: Path) -> tuple[str, str]:
    payload = _read_lenient(path)
    if payload is None:
        # Corrupt/unreadable receipts are ordered by run id so the newest
        # corrupt receipt still wins selection and fails closed on load.
        return (path.parent.name, path.parent.name)
    return _sort_key(payload, path)


def receipt_kind(payload: Mapping[str, Any]) -> str:
    """Return a receipt's kind, defaulting to ``'check'`` for older receipts."""
    kind = payload.get("receipt_kind")
    if isinstance(kind, str) and kind:
        if payload.get("status") in ("SANITY_PASS", "SANITY_FAIL") and kind != "sanity":
            return "sanity"
        return kind
    if payload.get("status") in ("SANITY_PASS", "SANITY_FAIL"):
        return "sanity"
    return "check"


def latest_receipt_path(
    target: Path,
    *,
    target_id: str | None = None,
    exclude_kinds: tuple[str, ...] = (),
) -> Path | None:
    """Newest receipt path by recorded timestamp, optionally filtered by target_id/kind.

    Corrupt receipts are not silently skipped: they participate in ordering
    (by run id) so the newest corrupt receipt fails closed on load. Receipts
    lacking ``receipt_kind`` default to ``"check"``.
    """
    excluded = frozenset(exclude_kinds)
    best: tuple[tuple[str, str], Path] | None = None
    for path in list_receipt_paths(target):
        payload = _read_lenient(path)
        if target_id is not None and payload is not None and payload.get("target_id") != target_id:
            continue
        if excluded and payload is not None and receipt_kind(payload) in excluded:
            continue
        key = _receipt_sort_key(path)
        if best is None or key > best[0]:
            best = (key, path)
    return best[1] if best else None


def latest_receipt(
    target: Path,
    *,
    target_id: str | None = None,
    exclude_kinds: tuple[str, ...] = (),
) -> dict[str, Any] | None:
    """Load (and strictly validate) the newest receipt; None when no receipt exists."""
    path = latest_receipt_path(target, target_id=target_id, exclude_kinds=exclude_kinds)
    if path is None:
        return None
    return load_receipt(target, path.parent.name)


def verify_receipt_tree(target: Path, verify_receipt: Any) -> list[dict[str, Any]]:
    """Verify every proof receipt/log under target using receipts_cmd's verifier."""
    items: list[dict[str, Any]] = []
    for path in sorted((target / ".brigade" / "proof" / "runs").glob("*/receipt.json")):
        receipt_items = verify_receipt(
            path,
            artifact_type="proof-receipt",
            log_type="proof-log",
            target=target,
            strict_proof=True,
        )
        items.extend(receipt_items)
        has_error = any(item.get("status") not in ("OK", "SIGNED-OK") for item in receipt_items)
        if has_error:
            continue
        payload = _read_lenient(path)
        if payload is None:
            continue
        try:
            validate(payload, sealed=True)
        except ProofReceiptError as exc:
            try:
                rel = str(path.relative_to(target))
            except ValueError:
                rel = str(path)
            items.append(
                {
                    "artifact_type": "proof-receipt",
                    "artifact_id": rel,
                    "status": "MISMATCH",
                    "check": "schema_validation",
                    "detail": str(exc),
                    "path": rel,
                }
            )
    return items
