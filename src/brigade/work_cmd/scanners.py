"""Compatibility facade for the split scanner work command module.

Attributes remain live views of their owning scanner seam. Assignment and
deletion are forwarded so monkeypatching ``brigade.work_cmd.scanners`` reaches
the callable or value seen by all module-reference callers.
"""
# ruff: noqa: F401

from __future__ import annotations

import importlib as _importlib
import sys as _sys
from types import ModuleType as _ModuleType
from typing import TYPE_CHECKING
from typing import Any as _Any

_MODULE_NAMES = (
    "scanner_execution",
    "scanner_inbox",
    "scanner_imports",
    "scanner_health",
    "scanner_cli",
)

# These were imports on the original scanners module. Every seam preserves the
# corresponding module global, so facade monkeypatches must be broadcast to
# every seam that binds it.
_SHARED_IMPORT_NAMES = (
    "Any",
    "Callable",
    "Counter",
    "Iterator",
    "Path",
    "Sequence",
    "_require_scanner_descriptor_operations",
    "_scanner_import_read_primitives_available",
    "_scanner_inbox_has_single_link",
    "_scanner_inbox_open_primitives_available",
    "_scanner_inbox_run_lock",
    "_scanner_inbox_writer_lock",
    "_verify_scanner_inbox_run_lock",
    "_verify_scanner_inbox_writer_lock",
    "apply_gitignore",
    "config_mod",
    "constants",
    "contextlib",
    "dataclass",
    "datetime",
    "dirfd_mod",
    "dogfood_cmd",
    "errno",
    "helpers",
    "inbox_lock",
    "json",
    "ledger_mod",
    "os",
    "proc_mod",
    "scanner_errors",
    "shutil",
    "stat",
    "sys",
    "tempfile",
    "timezone",
    "uuid4",
)

if TYPE_CHECKING:
    from .scanner_execution import (
        ScannerSnapshotLimitExceeded,
        _SCANNER_CHILD_ENV_ALLOWLIST,
        _SCANNER_CHILD_ENV_SANDBOXED,
        _SCANNER_RUNS_COMPONENTS,
        _SCANNER_RUN_DIRECTORY_AUTHORITIES,
        _SCANNER_RUN_PROOFS,
        _SCANNER_RUN_PUBLICATION_SNAPSHOTS,
        _SCANNER_SNAPSHOT_LIMIT_BYTES,
        _ScannerRunDirectoryAuthority,
        _ScannerRunProof,
        _apply_scanner_publication_snapshot,
        _bind_released_unbound_scanner_runs_root,
        _normalized_scanner_configuration,
        _open_scanner_run_directory,
        _open_scanner_runs_directory,
        _parent_gh_config_dir,
        _prebind_child_visible_directories,
        _record_scanner_import_proof,
        _register_scanner_run_proof,
        _release_scanner_run_directory_authority,
        _restore_scanner_run_file_snapshot,
        _scanner_child_environment,
        _scanner_child_environment_sandbox,
        _scanner_containment_required,
        _scanner_output_snapshot,
        _scanner_path_red_flag,
        _scanner_run_file_open_flags,
        _scanner_run_one,
        _scanner_run_proof,
        _scanner_run_receipt_path,
        _scanner_run_summary,
        _scanner_runs_directory_failure_message,
        _scanner_runs_directory_is_bound,
        _scanner_runs_dirfd_is_symlink_error,
        _scanner_runs_root_operator_message,
        _seed_child_authority_store,
        _trusted_builtin_scanner,
        _validate_scanner_run_directory,
        _validate_scanner_run_file,
        _write_scanner_run_file,
        _write_scanner_run_receipt,
    )
    from .scanner_inbox import (
        ScannerInputLimitExceeded,
        _INBOX_READ_MODE,
        _INBOX_TEMP_MODE,
        _SCANNER_INPUT_TOTAL_LIMIT_BYTES,
        _SCANNER_RECORD_LIMIT_BYTES,
        _ScannerInboxSnapshot,
        _append_scanner_inbox_bytes,
        _bounded_jsonl_rows,
        _fsync_scanner_inbox_parent,
        _open_scanner_inbox,
        _open_scanner_inbox_parent,
        _raw_jsonl_rows,
        _raw_row_object,
        _remove_scanner_inbox_at,
        _require_scanner_inbox_identity,
        _restore_scanner_inbox_bytes,
        _restore_scanner_inbox_from_snapshot,
        _restore_scanner_inbox_snapshot_direct,
        _revalidate_scanner_inbox_snapshot,
        _scanner_import_counts,
        _scanner_inbox_bytes,
        _scanner_inbox_descriptor_bytes,
        _scanner_inbox_identity,
        _scanner_inbox_imports,
        _scanner_inbox_lock_path,
        _scanner_inbox_parent_is_current,
        _scanner_inbox_path,
        _scanner_inbox_temp_name,
        _snapshot_scanner_inbox,
        _validate_scanner_inbox_at,
        _validate_scanner_inbox_descriptor,
        _validate_scanner_inbox_name_matches_descriptor,
        _write_scanner_inbox_bytes,
        _write_scanner_inbox_bytes_locked,
        _write_scanner_inbox_temp,
    )
    from .scanner_imports import (
        _LIFECYCLE_FIELD_KEYS,
        _SCANNER_LIFECYCLE_TRANSITIONS,
        _open_scanner_import_directory,
        _reconcile_known_row,
        _scanner_enrich_import_records,
        _scanner_import_fingerprint,
        _scanner_import_identity,
        _scanner_import_provenance,
        _scanner_import_relative_path,
        _scanner_read_import_jsonl,
        _scanner_row_status,
        _scanner_stamp_new_imports,
        _scanner_stamp_new_imports_locked,
        _scanner_validate_import_output,
        _validate_scanner_import_directories,
        _validate_scanner_import_leaf,
    )
    from .scanner_health import (
        _list_scanner_run_ids,
        _read_scanner_receipt_at,
        _required_scanner_ids,
        _scanner_due_items,
        _scanner_health,
        _scanner_health_issue_records,
        _scanner_is_due,
        _scanner_latest_success,
        _scanner_latest_sweep,
        _scanner_plan_payload,
        _scanner_read_receipt,
        _scanner_read_sweep,
        _scanner_receipt_collection,
        _scanner_receipts,
        _scanner_running_receipts,
        _scanner_source_map,
        _scanner_stale_hours,
        _scanner_sweep_health,
        _scanner_sweeps,
    )
    from .scanner_cli import (
        _open_scanner_config_parent,
        _publish_scanner_config,
        _scanners_run_payload,
        _select_scanners_for_run,
        scanners_doctor,
        scanners_init,
        scanners_list,
        scanners_plan,
        scanners_run,
        scanners_run_show,
        scanners_runs,
        scanners_show,
    )

_OWNERS = {
    "ScannerInputLimitExceeded": "scanner_inbox",
    "ScannerSnapshotLimitExceeded": "scanner_execution",
    "_INBOX_READ_MODE": "scanner_inbox",
    "_INBOX_TEMP_MODE": "scanner_inbox",
    "_LIFECYCLE_FIELD_KEYS": "scanner_imports",
    "_SCANNER_CHILD_ENV_ALLOWLIST": "scanner_execution",
    "_SCANNER_CHILD_ENV_SANDBOXED": "scanner_execution",
    "_SCANNER_INPUT_TOTAL_LIMIT_BYTES": "scanner_inbox",
    "_SCANNER_LIFECYCLE_TRANSITIONS": "scanner_imports",
    "_SCANNER_RECORD_LIMIT_BYTES": "scanner_inbox",
    "_SCANNER_RUNS_COMPONENTS": "scanner_execution",
    "_SCANNER_RUN_DIRECTORY_AUTHORITIES": "scanner_execution",
    "_SCANNER_RUN_PROOFS": "scanner_execution",
    "_SCANNER_RUN_PUBLICATION_SNAPSHOTS": "scanner_execution",
    "_SCANNER_SNAPSHOT_LIMIT_BYTES": "scanner_execution",
    "_ScannerInboxSnapshot": "scanner_inbox",
    "_ScannerRunDirectoryAuthority": "scanner_execution",
    "_ScannerRunProof": "scanner_execution",
    "_append_scanner_inbox_bytes": "scanner_inbox",
    "_apply_scanner_publication_snapshot": "scanner_execution",
    "_bind_released_unbound_scanner_runs_root": "scanner_execution",
    "_bounded_jsonl_rows": "scanner_inbox",
    "_fsync_scanner_inbox_parent": "scanner_inbox",
    "_list_scanner_run_ids": "scanner_health",
    "_normalized_scanner_configuration": "scanner_execution",
    "_open_scanner_config_parent": "scanner_cli",
    "_open_scanner_import_directory": "scanner_imports",
    "_open_scanner_inbox": "scanner_inbox",
    "_open_scanner_inbox_parent": "scanner_inbox",
    "_open_scanner_run_directory": "scanner_execution",
    "_open_scanner_runs_directory": "scanner_execution",
    "_parent_gh_config_dir": "scanner_execution",
    "_prebind_child_visible_directories": "scanner_execution",
    "_publish_scanner_config": "scanner_cli",
    "_raw_jsonl_rows": "scanner_inbox",
    "_raw_row_object": "scanner_inbox",
    "_read_scanner_receipt_at": "scanner_health",
    "_reconcile_known_row": "scanner_imports",
    "_record_scanner_import_proof": "scanner_execution",
    "_register_scanner_run_proof": "scanner_execution",
    "_release_scanner_run_directory_authority": "scanner_execution",
    "_remove_scanner_inbox_at": "scanner_inbox",
    "_require_scanner_inbox_identity": "scanner_inbox",
    "_required_scanner_ids": "scanner_health",
    "_restore_scanner_inbox_bytes": "scanner_inbox",
    "_restore_scanner_inbox_from_snapshot": "scanner_inbox",
    "_restore_scanner_inbox_snapshot_direct": "scanner_inbox",
    "_restore_scanner_run_file_snapshot": "scanner_execution",
    "_revalidate_scanner_inbox_snapshot": "scanner_inbox",
    "_scanner_child_environment": "scanner_execution",
    "_scanner_child_environment_sandbox": "scanner_execution",
    "_scanner_containment_required": "scanner_execution",
    "_scanner_due_items": "scanner_health",
    "_scanner_enrich_import_records": "scanner_imports",
    "_scanner_health": "scanner_health",
    "_scanner_health_issue_records": "scanner_health",
    "_scanner_import_counts": "scanner_inbox",
    "_scanner_import_fingerprint": "scanner_imports",
    "_scanner_import_identity": "scanner_imports",
    "_scanner_import_provenance": "scanner_imports",
    "_scanner_import_relative_path": "scanner_imports",
    "_scanner_inbox_bytes": "scanner_inbox",
    "_scanner_inbox_descriptor_bytes": "scanner_inbox",
    "_scanner_inbox_identity": "scanner_inbox",
    "_scanner_inbox_imports": "scanner_inbox",
    "_scanner_inbox_lock_path": "scanner_inbox",
    "_scanner_inbox_parent_is_current": "scanner_inbox",
    "_scanner_inbox_path": "scanner_inbox",
    "_scanner_inbox_temp_name": "scanner_inbox",
    "_scanner_is_due": "scanner_health",
    "_scanner_latest_success": "scanner_health",
    "_scanner_latest_sweep": "scanner_health",
    "_scanner_output_snapshot": "scanner_execution",
    "_scanner_path_red_flag": "scanner_execution",
    "_scanner_plan_payload": "scanner_health",
    "_scanner_read_import_jsonl": "scanner_imports",
    "_scanner_read_receipt": "scanner_health",
    "_scanner_read_sweep": "scanner_health",
    "_scanner_receipt_collection": "scanner_health",
    "_scanner_receipts": "scanner_health",
    "_scanner_row_status": "scanner_imports",
    "_scanner_run_file_open_flags": "scanner_execution",
    "_scanner_run_one": "scanner_execution",
    "_scanner_run_proof": "scanner_execution",
    "_scanner_run_receipt_path": "scanner_execution",
    "_scanner_run_summary": "scanner_execution",
    "_scanner_running_receipts": "scanner_health",
    "_scanner_runs_directory_failure_message": "scanner_execution",
    "_scanner_runs_directory_is_bound": "scanner_execution",
    "_scanner_runs_dirfd_is_symlink_error": "scanner_execution",
    "_scanner_runs_root_operator_message": "scanner_execution",
    "_scanner_source_map": "scanner_health",
    "_scanner_stale_hours": "scanner_health",
    "_scanner_stamp_new_imports": "scanner_imports",
    "_scanner_stamp_new_imports_locked": "scanner_imports",
    "_scanner_sweep_health": "scanner_health",
    "_scanner_sweeps": "scanner_health",
    "_scanner_validate_import_output": "scanner_imports",
    "_scanners_run_payload": "scanner_cli",
    "_seed_child_authority_store": "scanner_execution",
    "_select_scanners_for_run": "scanner_cli",
    "_snapshot_scanner_inbox": "scanner_inbox",
    "_trusted_builtin_scanner": "scanner_execution",
    "_validate_scanner_import_directories": "scanner_imports",
    "_validate_scanner_import_leaf": "scanner_imports",
    "_validate_scanner_inbox_at": "scanner_inbox",
    "_validate_scanner_inbox_descriptor": "scanner_inbox",
    "_validate_scanner_inbox_name_matches_descriptor": "scanner_inbox",
    "_validate_scanner_run_directory": "scanner_execution",
    "_validate_scanner_run_file": "scanner_execution",
    "_write_scanner_inbox_bytes": "scanner_inbox",
    "_write_scanner_inbox_bytes_locked": "scanner_inbox",
    "_write_scanner_inbox_temp": "scanner_inbox",
    "_write_scanner_run_file": "scanner_execution",
    "_write_scanner_run_receipt": "scanner_execution",
    "scanners_doctor": "scanner_cli",
    "scanners_init": "scanner_cli",
    "scanners_list": "scanner_cli",
    "scanners_plan": "scanner_cli",
    "scanners_run": "scanner_cli",
    "scanners_run_show": "scanner_cli",
    "scanners_runs": "scanner_cli",
    "scanners_show": "scanner_cli",
}

__all__ = sorted(name for name in _OWNERS if not name.startswith("_"))

_PARENT = __name__.rpartition(".")[0]


class _FacadeModule(_ModuleType):
    def __getattr__(self, name: str) -> _Any:
        owner = _OWNERS.get(name)
        if owner is not None:
            return getattr(_sys.modules[f"{_PARENT}.{owner}"], name)
        shared_modules = _SHARED_IMPORTS.get(name)
        if shared_modules:
            return getattr(_sys.modules[f"{_PARENT}.{shared_modules[0]}"], name)
        raise AttributeError(f"module {self.__name__!r} has no attribute {name!r}")

    def __setattr__(self, name: str, value: _Any) -> None:
        owner = _OWNERS.get(name)
        if owner is not None:
            setattr(_sys.modules[f"{_PARENT}.{owner}"], name, value)
            return
        shared_modules = _SHARED_IMPORTS.get(name)
        if shared_modules:
            for module_name in shared_modules:
                setattr(_sys.modules[f"{_PARENT}.{module_name}"], name, value)
            return
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        owner = _OWNERS.get(name)
        if owner is not None:
            delattr(_sys.modules[f"{_PARENT}.{owner}"], name)
            return
        shared_modules = _SHARED_IMPORTS.get(name)
        if shared_modules:
            for module_name in shared_modules:
                delattr(_sys.modules[f"{_PARENT}.{module_name}"], name)
            return
        super().__delattr__(name)


for _module_name in _MODULE_NAMES:
    _importlib.import_module(f"{_PARENT}.{_module_name}")

_SHARED_IMPORTS: dict[str, tuple[str, ...]] = {
    name: tuple(module_name for module_name in _MODULE_NAMES if name in vars(_sys.modules[f"{_PARENT}.{module_name}"]))
    for name in _SHARED_IMPORT_NAMES
}


def _forwarded_property(name: str) -> property:
    def get(module: _FacadeModule) -> _Any:
        return module.__getattr__(name)

    def set(module: _FacadeModule, value: _Any) -> None:
        module.__setattr__(name, value)

    def delete(module: _FacadeModule) -> None:
        module.__delattr__(name)

    return property(get, set, delete)


# Forwarded names are data descriptors, not facade dictionary entries. Attribute
# tools can therefore save and restore live values without deleting the owner.
for _name in (*_OWNERS, *_SHARED_IMPORTS):
    setattr(_FacadeModule, _name, _forwarded_property(_name))

_sys.modules[__name__].__class__ = _FacadeModule
