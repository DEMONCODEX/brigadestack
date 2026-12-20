#!/usr/bin/env python3
"""Generate a deterministic, duration-weighted pytest shard plan from nodeid JSONL events.

Consumes one or more per-nodeid JSONL files emitted by
``scripts/ci_pytest_shard.py --nodeid-events-out`` (and also accepts RFC 3.3
``duration_s`` terminal events) and writes a ``brigade.ci_shard_plan.v1`` JSON
mapping ``nodeid -> shard_index``.

Aggregation strategy (``per-source-best-attempt-then-median``):
1. Per input file, group valid events by ``nodeid``. If multiple attempts exist
   for the same nodeid within one file (for example, a failed attempt 1 followed
   by a passing retry attempt 2), prefer passing attempts when any exist and
   otherwise keep all attempts; within that set, select the highest ``attempt``
   number and take the median duration if duplicate records share that attempt.
2. Across input files, take the median of the per-source representative
   durations for each nodeid. Using the median naturally resists single-run
   runner stalls and uniform duplicate inputs.
3. Missing, non-numeric, NaN, infinite, or negative durations are clamped to
   ``0.0`` seconds. If ``--outlier-cap`` is set, aggregated durations above the
   cap are clamped to the cap.

Balancing algorithm (``lpt-greedy-v1``):
- Optional ``--min-duration`` (default ``0.0``) separates heavy nodeids
  (``duration >= min_duration``) from fast nodeids (``duration < min_duration``).
- Fast nodeids are omitted from ``assignments`` so runtime falls back to the
  existing ``sha256`` hash split (``shard_for_nodeid``), and their durations
  pre-seed each shard's initial bin load.
- Heavy nodeids are sorted by ``(-duration, nodeid)`` (Longest Processing Time
  first with deterministic lexicographical tie-break) and greedily placed onto
  the shard minimizing ``(current_load, pinned_count, shard_index)``.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import statistics
import sys
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci_pytest_shard import (  # noqa: E402
    SHARD_PLAN_SCHEMA,
    compute_plan_digest,
    load_shard_plan,
    shard_for_nodeid,
)

ALGORITHM_VERSION = "lpt-greedy-v1"
AGGREGATION_STRATEGY = "per-source-best-attempt-then-median"
_NON_TERMINAL_EVENTS = frozenset({"start", "meta"})


@dataclass(frozen=True)
class AggregatedDurations:
    weights: dict[str, float]
    input_files: int
    events_read: int
    skipped_lines: int
    missing_duration_events: int
    capped_nodeids: int


def _parse_duration(event: Mapping[str, Any]) -> tuple[float, bool]:
    """Return ``(non_negative_seconds, was_missing_or_invalid)``."""
    raw = event.get("duration_seconds")
    if raw is None and "duration_s" in event:
        raw = event.get("duration_s")
    if raw is None or isinstance(raw, bool):
        return 0.0, True
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return 0.0, True
    if not math.isfinite(value) or value < 0.0:
        return 0.0, True
    return value, False


def _parse_attempt(event: Mapping[str, Any]) -> int:
    raw = event.get("attempt")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 1:
        return raw
    raw_retry = event.get("retry")
    if isinstance(raw_retry, int) and not isinstance(raw_retry, bool) and raw_retry >= 0:
        return raw_retry + 1
    return 1


def _is_passing_outcome(event: Mapping[str, Any]) -> bool:
    outcome = event.get("outcome")
    if isinstance(outcome, str):
        return outcome == "passed"
    kind = event.get("event")
    if isinstance(kind, str):
        return kind == "pass"
    return False


def _read_source_events(path: Path) -> tuple[list[dict[str, Any]], int]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read nodeid events file {path}: {exc}") from exc
    events: list[dict[str, Any]] = []
    skipped = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if not isinstance(value, dict):
            skipped += 1
            continue
        if value.get("event") in _NON_TERMINAL_EVENTS:
            continue
        nodeid = value.get("nodeid")
        if not isinstance(nodeid, str) or not nodeid:
            skipped += 1
            continue
        events.append(value)
    return events, skipped


def aggregate_nodeid_durations(
    paths: Sequence[Path | str],
    *,
    outlier_cap_seconds: float | None = None,
) -> AggregatedDurations:
    """Aggregate per-nodeid durations across one or more JSONL event files."""
    if not paths:
        raise ValueError("at least one nodeid events file is required")
    if outlier_cap_seconds is not None and (
        isinstance(outlier_cap_seconds, bool) or not math.isfinite(outlier_cap_seconds) or outlier_cap_seconds <= 0.0
    ):
        raise ValueError("outlier_cap_seconds must be a positive finite number")

    per_nodeid_samples: dict[str, list[float]] = {}
    events_read = 0
    skipped_lines = 0
    missing_duration_events = 0

    for raw_path in paths:
        source_events, skipped = _read_source_events(Path(raw_path))
        skipped_lines += skipped
        events_read += len(source_events)

        grouped: dict[str, list[tuple[bool, int, float]]] = {}
        for event in source_events:
            duration, missing = _parse_duration(event)
            if missing:
                missing_duration_events += 1
            grouped.setdefault(event["nodeid"], []).append(
                (_is_passing_outcome(event), _parse_attempt(event), duration)
            )

        for nodeid, records in grouped.items():
            passing = [record for record in records if record[0]]
            pool = passing if passing else records
            max_attempt = max(record[1] for record in pool)
            chosen = [record[2] for record in pool if record[1] == max_attempt]
            representative = float(statistics.median(chosen))
            per_nodeid_samples.setdefault(nodeid, []).append(representative)

    if not per_nodeid_samples:
        raise ValueError("no valid nodeid events found in input files")

    weights: dict[str, float] = {}
    capped_nodeids = 0
    for nodeid in sorted(per_nodeid_samples):
        weight = float(statistics.median(per_nodeid_samples[nodeid]))
        if outlier_cap_seconds is not None and weight > outlier_cap_seconds:
            weight = float(outlier_cap_seconds)
            capped_nodeids += 1
        weights[nodeid] = round(max(0.0, weight), 6)

    return AggregatedDurations(
        weights=weights,
        input_files=len(paths),
        events_read=events_read,
        skipped_lines=skipped_lines,
        missing_duration_events=missing_duration_events,
        capped_nodeids=capped_nodeids,
    )


def build_shard_plan(
    weights: Mapping[str, float],
    *,
    shard_count: int,
    min_duration_seconds: float = 0.0,
    outlier_cap_seconds: float | None = None,
    exclude_patterns: Sequence[str] = (),
    input_files: int = 0,
    events_read: int = 0,
    skipped_lines: int = 0,
    missing_duration_events: int = 0,
    capped_nodeids: int = 0,
) -> dict[str, Any]:
    """Build a deterministic LPT-balanced shard plan payload from aggregated weights."""
    if type(shard_count) is not int or shard_count <= 0:
        raise ValueError("shard_count must be a positive integer")
    if isinstance(min_duration_seconds, bool) or not math.isfinite(min_duration_seconds) or min_duration_seconds < 0.0:
        raise ValueError("min_duration_seconds must be a non-negative finite number")
    compiled_excludes: list[re.Pattern[str]] = []
    for pattern in exclude_patterns:
        try:
            compiled_excludes.append(re.compile(pattern, re.IGNORECASE))
        except re.error as exc:
            raise ValueError(f"invalid exclude regex {pattern!r}: {exc}") from exc

    loads = [0.0] * shard_count
    pinned_counts = [0] * shard_count
    fallback_counts = [0] * shard_count
    pinned_items: list[tuple[float, str]] = []

    for nodeid, raw_weight in weights.items():
        if not isinstance(nodeid, str) or not nodeid:
            raise ValueError(f"invalid nodeid in weights: {nodeid!r}")
        weight = max(0.0, float(raw_weight)) if math.isfinite(float(raw_weight)) else 0.0
        excluded = any(regex.search(nodeid) for regex in compiled_excludes)
        if weight >= min_duration_seconds and not excluded:
            pinned_items.append((weight, nodeid))
        else:
            target = shard_for_nodeid(nodeid, shard_count)
            loads[target] += weight
            fallback_counts[target] += 1

    # LPT greedy bin-packing: heaviest first, deterministic nodeid tie-break.
    pinned_items.sort(key=lambda item: (-item[0], item[1]))
    raw_assignments: dict[str, int] = {}
    for weight, nodeid in pinned_items:
        target = min(range(shard_count), key=lambda idx: (loads[idx], pinned_counts[idx], idx))
        raw_assignments[nodeid] = target
        loads[target] += weight
        pinned_counts[target] += 1

    assignments = {nodeid: raw_assignments[nodeid] for nodeid in sorted(raw_assignments)}
    digest = compute_plan_digest(schema=SHARD_PLAN_SCHEMA, shard_count=shard_count, assignments=assignments)

    min_load = min(loads)
    max_load = max(loads)
    total_seconds = sum(loads)
    spread = max_load - min_load
    imbalance_ratio = round(max_load / min_load, 4) if min_load > 0.0 else (1.0 if max_load == 0.0 else None)

    shards = [
        {
            "shard_index": idx,
            "pinned_count": pinned_counts[idx],
            "fallback_count": fallback_counts[idx],
            "estimated_seconds": round(loads[idx], 6),
        }
        for idx in range(shard_count)
    ]

    return {
        "schema": SHARD_PLAN_SCHEMA,
        "algorithm": ALGORITHM_VERSION,
        "aggregation": {
            "strategy": AGGREGATION_STRATEGY,
            "min_duration_seconds": round(float(min_duration_seconds), 6),
            "outlier_cap_seconds": round(float(outlier_cap_seconds), 6) if outlier_cap_seconds is not None else None,
        },
        "shard_count": shard_count,
        "digest": digest,
        "summary": {
            "total_nodeids": len(weights),
            "pinned_nodeids": len(assignments),
            "fallback_nodeids": len(weights) - len(assignments),
            "total_estimated_seconds": round(total_seconds, 6),
            "min_shard_seconds": round(min_load, 6),
            "max_shard_seconds": round(max_load, 6),
            "spread_seconds": round(spread, 6),
            "imbalance_ratio": imbalance_ratio,
            "input_files": input_files,
            "events_read": events_read,
            "skipped_lines": skipped_lines,
            "missing_duration_events": missing_duration_events,
            "capped_nodeids": capped_nodeids,
        },
        "shards": shards,
        "assignments": assignments,
    }


def generate_shard_plan(
    paths: Sequence[Path | str],
    *,
    shard_count: int,
    min_duration_seconds: float = 0.0,
    outlier_cap_seconds: float | None = None,
    exclude_patterns: Sequence[str] = (),
) -> dict[str, Any]:
    aggregated = aggregate_nodeid_durations(paths, outlier_cap_seconds=outlier_cap_seconds)
    return build_shard_plan(
        aggregated.weights,
        shard_count=shard_count,
        min_duration_seconds=min_duration_seconds,
        outlier_cap_seconds=outlier_cap_seconds,
        exclude_patterns=exclude_patterns,
        input_files=aggregated.input_files,
        events_read=aggregated.events_read,
        skipped_lines=aggregated.skipped_lines,
        missing_duration_events=aggregated.missing_duration_events,
        capped_nodeids=aggregated.capped_nodeids,
    )


def format_plan_json(plan: Mapping[str, Any], *, compact: bool = False) -> str:
    if compact:
        return json.dumps(plan, separators=(",", ":")) + "\n"
    return json.dumps(plan, indent=2) + "\n"


def _expand_inputs(raw_inputs: Iterable[str]) -> list[Path]:
    paths: list[Path] = []
    for raw in raw_inputs:
        candidate = Path(raw)
        if candidate.is_dir():
            paths.extend(sorted(p for p in candidate.rglob("*.jsonl") if p.is_file()))
        else:
            paths.append(candidate)
    return paths


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify a deterministic duration-weighted pytest shard plan."
    )
    parser.add_argument("--shard-count", type=int, required=True, help="Number of pytest shards")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output path for the generated shard plan JSON (writes to stdout if omitted)",
    )
    parser.add_argument(
        "--min-duration",
        type=float,
        default=0.0,
        help="Only pin nodeids with aggregated duration >= seconds; faster tests stay on sha256 fallback (default: 0.0)",
    )
    parser.add_argument(
        "--outlier-cap",
        type=float,
        default=None,
        help="Optional maximum aggregated duration in seconds per nodeid before LPT bin-packing",
    )
    parser.add_argument(
        "--exclude-regex",
        action="append",
        default=[],
        help="Regex matching nodeids to keep on sha256 fallback instead of pinning in assignments (repeatable)",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON instead of indented JSON",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        default=None,
        help="Verify an existing shard plan JSON file against --shard-count and exit",
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        help="One or more nodeid-events JSONL files (or directories containing *.jsonl files)",
    )
    parsed = parser.parse_args(argv)

    if parsed.verify is not None:
        if parsed.inputs:
            parser.error("--verify does not accept positional input files")
        try:
            verified = load_shard_plan(parsed.verify, expected_shard_count=parsed.shard_count)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(
            f"verified {verified.path}: schema={verified.schema} shards={verified.shard_count} "
            f"pinned={len(verified.assignments)} digest={verified.digest}"
        )
        return 0

    if not parsed.inputs:
        parser.error("at least one nodeid-events JSONL input file or directory is required")

    input_paths = _expand_inputs(parsed.inputs)
    try:
        plan = generate_shard_plan(
            input_paths,
            shard_count=parsed.shard_count,
            min_duration_seconds=parsed.min_duration,
            outlier_cap_seconds=parsed.outlier_cap,
            exclude_patterns=parsed.exclude_regex,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered = format_plan_json(plan, compact=parsed.compact)
    if parsed.output is not None:
        parsed.output.parent.mkdir(parents=True, exist_ok=True)
        parsed.output.write_text(rendered, encoding="utf-8")
        summary = plan["summary"]
        print(
            f"wrote {parsed.output}: shards={plan['shard_count']} pinned={summary['pinned_nodeids']}/"
            f"{summary['total_nodeids']} spread={summary['spread_seconds']:.2f}s digest={plan['digest'][:12]}"
        )
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
