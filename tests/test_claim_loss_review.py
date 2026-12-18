"""Review regressions for claim-loss cleanup and terminal classification."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from tests._fifo import make_fifo
from brigade import agents, cli, fleet_client, fleet_session_bootstrap, proc, runguard
from brigade import dirfd, localio, run_budget, run_transport
from tests.test_aboyeur import _roster
from tests._posix import requires_dirfd


@pytest.fixture
def claimed_run(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    (ws / ".brigade").mkdir(parents=True)
    roster = ws / "roster.toml"
    roster.write_text(
        'orchestrator = "chef"\n[agents.chef]\ncli = "codex"\nrole = "plan"\nmodel = "planner-fixture"\n'
        '[agents.coder]\ncli = "codex"\nrole = "code"\nmodel = "worker-fixture"\n'
    )
    callbacks = {}

    @contextmanager
    def claim(*args, **kwargs):
        callbacks["lost"] = kwargs["on_claim_lost"]
        yield fleet_client.ClaimDecision(True, "ok")

    monkeypatch.setattr(fleet_client, "repo_claim", claim)
    monkeypatch.setattr(fleet_client, "load_model_policy_snapshot", lambda: {"state": "unconfigured", "models": []})
    monkeypatch.setattr(fleet_session_bootstrap, "ensure_prompt", lambda prompt, **kwargs: prompt)

    def run(*, direct=False, transport="exec"):
        argv = [
            "run",
            "do something",
            "--roster",
            str(roster),
            "--cwd",
            str(ws),
            "--codex-transport",
            transport,
            "--no-code-graph",
            "--no-evidence",
            "--no-route",
        ]
        if direct:
            argv += ["--worker", "coder"]
        return cli.main(argv)

    return ws, callbacks, run


def _receipt(ws):
    return json.loads(next((ws / ".brigade" / "runs").glob("*/run.json")).read_text())


def test_canceled_registry_refuses_popen(monkeypatch):
    registry = proc.ProcessRegistry()
    registry.cancel()

    def forbidden(*args, **kwargs):
        raise AssertionError("canceled registry launched a child")

    monkeypatch.setattr(proc.subprocess, "Popen", forbidden)
    with pytest.raises(proc.ProcessCancelledError):
        proc.run([sys.executable, "-c", "pass"], process_registry=registry)


def test_registry_keeps_observed_cancellation_outcomes(monkeypatch):
    class Exited:
        def poll(self):
            return 0

    process = Exited()
    monkeypatch.setattr(proc, "_terminate_processes", lambda *args, **kwargs: None)
    registry = proc.ProcessRegistry()
    registry.register(process, seat="coder")
    observed = registry.cancel()
    registry.unregister(process)
    assert observed == (proc.ProcessCancelOutcome("coder", "interrupted"),)
    assert registry.cancel() == observed


def test_repeated_cancel_resignals_only_survivors(monkeypatch):
    class Process:
        running = True

        def poll(self):
            return None if self.running else 0

    process = Process()
    calls = []

    def terminate(batch, **kwargs):
        calls.append(batch)
        if len(calls) == 2:
            process.running = False

    monkeypatch.setattr(proc, "_terminate_processes", terminate)
    registry = proc.ProcessRegistry()
    registry.register(process, seat="coder")
    assert registry.cancel() == (proc.ProcessCancelOutcome("coder", "still_active"),)
    assert registry.cancel() == (proc.ProcessCancelOutcome("coder", "interrupted"),)
    registry.cancel()
    assert calls == [(process,), (process,)], "exited process identities must not be signalled again"


@pytest.mark.parametrize("scheduler", ["waves", "dag"])
def test_interrupt_shutdown_preserves_worker_retention(tmp_path, monkeypatch, scheduler):
    started = threading.Event()
    interrupted = threading.Event()

    def worker(*args, **kwargs):
        started.set()
        assert interrupted.wait(5)
        raise runguard.RetainRunLockError("worker receipt unavailable")

    def interrupt_completion(futures):
        assert started.wait(5)
        raise KeyboardInterrupt

    monkeypatch.setattr(agents, "run_agent", worker)
    monkeypatch.setattr(run_transport, "as_completed", interrupt_completion)
    error = None
    try:
        with runguard.run_lock(tmp_path):
            run_transport.dispatch(
                [run_transport.Assignment(worker="coder", task="inspect", stage=1, covers=("inspect",))],
                _roster(),
                build_prompt=lambda *args, **kwargs: "inspect",
                run_appserver_worker=lambda *args, **kwargs: pytest.fail("unused app-server"),
                event_writer=lambda *args, **kwargs: None,
                cwd=tmp_path,
                scheduler=scheduler,
                route_dependencies={"inspect": ()},
                on_interrupt=interrupted.set,
            )
    except BaseException as exc:
        error = exc
    assert isinstance(error, runguard.RetainRunLockError), f"worker retention failure lost: {error!r}"
    assert isinstance(error.__context__, KeyboardInterrupt)
    assert runguard.lock_path(tmp_path).exists()


def _assert_retention_diagnostic_recovery(workspace, run_dir, original_receipt, monkeypatch):
    run_json = run_dir / "run.json"
    assert run_json.read_bytes() == original_receipt
    pending = json.loads(run_json.read_text())
    assert pending["status"] == "dispatching"
    assert not {"failure", "failure_phase", "error", "finished_at"} & pending.keys()
    assert "retention_diagnostics" not in pending
    sidecar = run_dir / "retention-diagnostics.json"
    assert "budget-policy: worker dispatch denied" in sidecar.read_text()
    saved = json.loads(sidecar.read_text())
    owner = runguard.read_lock_owner(runguard.lock_path(workspace))
    assert saved.get("owner_token") == owner["owner_token"]
    diagnostics = saved["diagnostics"]
    assert any("budget-policy: worker dispatch denied" in diagnostic for diagnostic in diagnostics)
    monkeypatch.setattr(runguard, "_pid_is_active", lambda pid: False)
    assert runguard.recover_stale_run(workspace, run_dir) is True
    recovered = json.loads(run_json.read_text())
    assert "retention_diagnostics" not in recovered
    assert recovered["status"] == "failed"
    assert recovered["failure"]["kind"] == "owner-process-exited"
    assert recovered["failure"]["prior_status"] == "dispatching"
    if dirfd.posix_available() and getattr(os, "O_NONBLOCK", 0):
        for diagnostic in diagnostics:
            assert diagnostic in recovered["failure"]["detail"]
            assert diagnostic in recovered["error"]
    else:
        assert recovered["failure"]["detail"].endswith("is no longer active")
    assert not runguard.lock_path(workspace).exists()


@pytest.mark.parametrize("scheduler", ["waves", "dag"])
@pytest.mark.parametrize("diagnostic_write_fails", [False, True])
def test_sibling_retention_records_replaced_budget_denial(tmp_path, monkeypatch, scheduler, diagnostic_write_fails):
    # The sibling must be running before the budget denial reaches the
    # scheduler. Its denial handler cancels pending futures, so a sibling whose
    # pool thread has not dequeued it yet is cancelled and never runs. Then
    # there is no retention error to replace the denial (#2206).
    both_started = threading.Barrier(2)
    budget_raised = threading.Event()
    scheduler_saw_budget = threading.Event()
    retained = runguard.RetainRunLockError("sibling receipt unavailable")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    run_json = run_dir / "run.json"
    original_receipt = json.dumps({"status": "dispatching"})
    run_json.write_text(original_receipt)
    original_bytes = run_json.read_bytes()
    diagnostic_path = run_dir / "retention-diagnostics.json"
    write_attempts = []
    write_json = localio.write_json

    def fail_diagnostic_write(path, payload):
        if path == diagnostic_path:
            write_attempts.append(path)
            raise OSError("diagnostic disk full")
        write_json(path, payload)

    if diagnostic_write_fails:
        monkeypatch.setattr(localio, "write_json", fail_diagnostic_write)

    def worker(cli_ref, *args, **kwargs):
        both_started.wait(timeout=5)
        if cli_ref == "codex":
            budget_raised.set()
            raise run_budget.BudgetPolicyError(
                "token ceiling reached",
                code="budget_denied",
                dimension="tokens",
                exhausted=True,
                request_id="req-1",
            )
        assert scheduler_saw_budget.wait(5)
        raise retained

    def budget_first(futures):
        # Hand the scheduler the budget failure before the sibling can retain,
        # so as_completed ordering cannot decide which error the scheduler sees.
        assert budget_raised.wait(5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            for future in futures:
                if future.done() and isinstance(future.exception(), run_budget.BudgetPolicyError):
                    scheduler_saw_budget.set()
                    yield future
                    return
            time.sleep(0.005)
        pytest.fail("budget failure never completed")

    monkeypatch.setattr(agents, "run_agent", worker)
    monkeypatch.setattr(run_transport, "as_completed", budget_first)
    error = None
    try:
        with runguard.run_lock(tmp_path, run_dir=run_dir):
            run_transport.dispatch(
                [
                    run_transport.Assignment(worker="reviewer", task="review", stage=1, covers=("review",)),
                    run_transport.Assignment(worker="coder", task="inspect", stage=1, covers=("inspect",)),
                ],
                _roster(),
                build_prompt=lambda *args, **kwargs: "inspect",
                run_appserver_worker=lambda *args, **kwargs: pytest.fail("unused app-server"),
                event_writer=lambda *args, **kwargs: None,
                cwd=tmp_path,
                output_dir=run_dir,
                scheduler=scheduler,
                route_dependencies={"review": (), "inspect": ()},
            )
    except BaseException as exc:
        error = exc
    assert error is retained, f"sibling retention failure lost: {error!r}"
    notes = "\n".join(getattr(error, "__notes__", ()))
    assert "budget-policy: worker dispatch denied" in notes
    assert runguard.lock_path(tmp_path).exists()
    assert run_json.read_bytes() == original_bytes
    if diagnostic_write_fails:
        assert write_attempts == [diagnostic_path]
        assert not diagnostic_path.exists()
    else:
        _assert_retention_diagnostic_recovery(tmp_path, run_dir, original_bytes, monkeypatch)


@pytest.mark.parametrize("scheduler", ["waves", "dag"])
@pytest.mark.parametrize("receipt_state", ["malformed", "unreadable"])
@pytest.mark.parametrize("linked_origin", [False, True])
def test_retention_diagnostic_survives_worker_worktree(tmp_path, monkeypatch, scheduler, receipt_state, linked_origin):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    (repo / "tracked.txt").write_text("base\n")
    subprocess.run(["git", "add", "tracked.txt"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "base"], cwd=repo, check=True)
    workspace = repo
    if linked_origin:
        workspace = runguard.create_detached_worktree(repo, tmp_path / "original-workspace")
    worktree = runguard.create_detached_worktree(workspace, tmp_path / "worker-worktree")
    run_dir = tmp_path / "custom-output"
    run_dir.mkdir()
    run_json = run_dir / "run.json"
    original = b"{broken" if receipt_state == "malformed" else b'{"status": "dispatching"}'
    run_json.write_bytes(original)
    read_json_dict = localio.read_json_dict

    def unreadable_receipt(path):
        if path == run_json and receipt_state == "unreadable":
            raise PermissionError("run receipt is unreadable")
        return read_json_dict(path)

    monkeypatch.setattr(localio, "read_json_dict", unreadable_receipt)
    retained = runguard.RetainRunLockError("worker receipt unavailable")
    started = threading.Barrier(2)

    def worker(cli_ref, *args, **kwargs):
        started.wait(timeout=5)
        if cli_ref == "codex":
            raise run_budget.BudgetPolicyError(
                "token ceiling reached", code="budget_denied", dimension="tokens", exhausted=True, request_id="req-1"
            )
        raise retained

    monkeypatch.setattr(agents, "run_agent", worker)
    with pytest.raises(runguard.RetainRunLockError) as raised:
        with runguard.run_lock(workspace, run_dir=run_dir):
            run_transport.dispatch(
                [
                    run_transport.Assignment(worker="reviewer", task="review", stage=1, covers=("review",)),
                    run_transport.Assignment(worker="coder", task="inspect", stage=1, covers=("inspect",)),
                ],
                _roster(),
                build_prompt=lambda *args, **kwargs: "inspect",
                run_appserver_worker=lambda *args, **kwargs: pytest.fail("unused app-server"),
                event_writer=lambda *args, **kwargs: None,
                cwd=worktree,
                output_dir=run_dir,
                scheduler=scheduler,
                route_dependencies={"review": (), "inspect": ()},
            )
    assert raised.value is retained
    assert runguard.lock_path(workspace).exists()
    assert run_json.read_bytes() == original
    saved = json.loads((run_dir / runguard.RETENTION_DIAGNOSTICS_NAME).read_text())
    owner = runguard.read_lock_owner(runguard.lock_path(workspace))
    assert saved["owner_token"] == owner["owner_token"]
    assert any("BudgetPolicyError: token ceiling reached" in note for note in saved["diagnostics"])
    monkeypatch.setattr(localio, "read_json_dict", read_json_dict)
    monkeypatch.setattr(runguard, "_pid_is_active", lambda pid: False)
    assert runguard.recover_stale_run(workspace, run_dir) is True
    recovered = json.loads(run_json.read_text())
    assert recovered["status"] == "failed"
    if receipt_state == "malformed":
        assert Path(recovered["recovery_preserved_artifact"]).read_bytes() == original
    if dirfd.posix_available() and getattr(os, "O_NONBLOCK", 0):
        assert "BudgetPolicyError: token ceiling reached" in recovered["failure"]["detail"]
    assert not runguard.lock_path(workspace).exists()


def test_retention_diagnostic_lock_context_restores_nested_owner(tmp_path):
    outer_workspace, inner_workspace = tmp_path / "outer-workspace", tmp_path / "inner-workspace"
    outer_run, inner_run = tmp_path / "outer-output", tmp_path / "inner-output"
    outer_run.mkdir()
    inner_run.mkdir()
    error = runguard.RetainRunLockError("receipt unavailable")
    with pytest.raises(runguard.RetainRunLockError):
        with runguard.run_lock(outer_workspace, run_dir=outer_run):
            with runguard.run_lock(inner_workspace, run_dir=inner_run):
                run_transport._add_note(error, "inner failure", inner_run, tmp_path)
            run_transport._add_note(error, "outer failure", outer_run, tmp_path)
            raise error
    outer_sidecar = outer_run / runguard.RETENTION_DIAGNOSTICS_NAME
    original = outer_sidecar.read_bytes()
    assert (
        json.loads(original)["owner_token"]
        == runguard.read_lock_owner(runguard.lock_path(outer_workspace))["owner_token"]
    )
    assert (inner_run / runguard.RETENTION_DIAGNOSTICS_NAME).exists()
    # The retained lease still exists, but the context must no longer select it.
    run_transport._add_note(error, "outside the lock context", outer_run, tmp_path)
    assert outer_sidecar.read_bytes() == original


@pytest.mark.parametrize("field", ["pid", "run_dir", "owner_token"])
def test_retention_diagnostic_rejects_replaced_context_owner(tmp_path, field):
    workspace, run_dir = tmp_path / "workspace", tmp_path / "output"
    run_dir.mkdir()
    with runguard.run_lock(workspace, run_dir=run_dir) as lock:
        owner_file = lock / "owner.json"
        owner = json.loads(owner_file.read_text())
        owner[field] = {"pid": os.getpid() + 1, "run_dir": str(tmp_path / "other-run"), "owner_token": "replacement"}[
            field
        ]
        owner_file.write_text(json.dumps(owner))
        run_transport._add_note(RuntimeError("failure"), "diagnostic", run_dir, workspace)
        assert not (run_dir / runguard.RETENTION_DIAGNOSTICS_NAME).exists()


@pytest.mark.parametrize("scheduler", ["waves", "dag"])
@pytest.mark.parametrize("formatting_error", [RuntimeError, KeyboardInterrupt])
def test_unprintable_scheduler_failure_preserves_sibling_retention(tmp_path, monkeypatch, scheduler, formatting_error):
    class UnprintableBudgetError(run_budget.BudgetPolicyError):
        def __str__(self):
            raise formatting_error("failure formatting interrupted")

    both_started = threading.Barrier(2)
    retained = runguard.RetainRunLockError("sibling receipt unavailable")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    run_json = run_dir / "run.json"
    run_json.write_text(json.dumps({"status": "dispatching"}))
    original_receipt = run_json.read_bytes()

    def worker(cli_ref, *args, **kwargs):
        both_started.wait(timeout=5)
        if cli_ref == "codex":
            raise UnprintableBudgetError(
                "budget denied", code="budget_denied", dimension="tokens", exhausted=True, request_id="req-unprintable"
            )
        raise retained

    def budget_first(futures):
        for future in futures:
            if isinstance(future.exception(timeout=5), UnprintableBudgetError):
                yield future
                return
        pytest.fail("budget failure never completed")

    monkeypatch.setattr(agents, "run_agent", worker)
    monkeypatch.setattr(run_transport, "as_completed", budget_first)
    error = None
    try:
        with runguard.run_lock(tmp_path, run_dir=run_dir):
            run_transport.dispatch(
                [
                    run_transport.Assignment(worker="reviewer", task="review", stage=1, covers=("review",)),
                    run_transport.Assignment(worker="coder", task="inspect", stage=1, covers=("inspect",)),
                ],
                _roster(),
                build_prompt=lambda *args, **kwargs: "inspect",
                run_appserver_worker=lambda *args, **kwargs: pytest.fail("unused app-server"),
                event_writer=lambda *args, **kwargs: None,
                cwd=tmp_path,
                output_dir=run_dir,
                scheduler=scheduler,
                route_dependencies={"review": (), "inspect": ()},
            )
    except BaseException as exc:
        error = exc
    assert error is retained, type(error).__name__
    assert runguard.lock_path(tmp_path).exists()
    assert run_json.read_bytes() == original_receipt
    diagnostic = "replaced scheduler failure: budget-policy: worker dispatch denied"
    assert diagnostic in getattr(error, "__notes__", ())
    sidecar = json.loads((run_dir / "retention-diagnostics.json").read_text())
    assert sidecar["diagnostics"] == [diagnostic]


@pytest.mark.parametrize("scheduler", ["waves", "dag"])
def test_retention_first_records_sibling_budget_denial(tmp_path, monkeypatch, scheduler):
    retain_raised = threading.Event()
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "run.json").write_text(json.dumps({"status": "dispatching"}))
    original_receipt = (run_dir / "run.json").read_bytes()

    def worker(cli_ref, *args, **kwargs):
        if cli_ref == "codex":
            assert retain_raised.wait(5)
            raise run_budget.BudgetPolicyError(
                "token ceiling reached",
                code="budget_denied",
                dimension="tokens",
                exhausted=True,
                request_id="req-1",
            )
        retain_raised.set()
        raise runguard.RetainRunLockError("sibling receipt unavailable")

    def retention_first(futures):
        assert retain_raised.wait(5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            for future in futures:
                if future.done() and isinstance(future.exception(), runguard.RetainRunLockError):
                    yield future
                    return
            time.sleep(0.005)
        pytest.fail("retention failure never completed")

    monkeypatch.setattr(agents, "run_agent", worker)
    monkeypatch.setattr(run_transport, "as_completed", retention_first)
    error = None
    try:
        with runguard.run_lock(tmp_path, run_dir=run_dir):
            run_transport.dispatch(
                [
                    run_transport.Assignment(worker="reviewer", task="review", stage=1, covers=("review",)),
                    run_transport.Assignment(worker="coder", task="inspect", stage=1, covers=("inspect",)),
                ],
                _roster(),
                build_prompt=lambda *args, **kwargs: "inspect",
                run_appserver_worker=lambda *args, **kwargs: pytest.fail("unused app-server"),
                event_writer=lambda *args, **kwargs: None,
                cwd=tmp_path,
                output_dir=run_dir,
                scheduler=scheduler,
                route_dependencies={"review": (), "inspect": ()},
            )
    except BaseException as exc:
        error = exc
    assert isinstance(error, runguard.RetainRunLockError), f"retention failure lost: {error!r}"
    notes = "\n".join(getattr(error, "__notes__", ()))
    assert "sibling worker failure: budget-policy: worker dispatch denied" in notes
    assert runguard.lock_path(tmp_path).exists()
    _assert_retention_diagnostic_recovery(tmp_path, run_dir, original_receipt, monkeypatch)


@pytest.mark.parametrize(
    "sidecar_bytes",
    [b"{", b'{"diagnostics": "not a list"}', b" " * 65536 + b"{", None],
    ids=["invalid-json", "invalid-shape", "oversized", "unreadable-directory"],
)
def test_stale_recovery_ignores_unusable_retention_diagnostics(tmp_path, monkeypatch, sidecar_bytes):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    run_json = run_dir / "run.json"
    run_json.write_text(json.dumps({"status": "dispatching"}))
    sidecar = run_dir / "retention-diagnostics.json"
    if sidecar_bytes is None:
        sidecar.mkdir()
    else:
        sidecar.write_bytes(sidecar_bytes)
    with pytest.raises(runguard.RetainRunLockError):
        with runguard.run_lock(tmp_path, run_dir=run_dir):
            raise runguard.RetainRunLockError("receipt unavailable")
    monkeypatch.setattr(runguard, "_pid_is_active", lambda pid: False)
    assert runguard.recover_stale_run(tmp_path, run_dir) is True
    recovered = json.loads(run_json.read_text())
    assert recovered["status"] == "failed"
    assert recovered["failure"]["kind"] == "owner-process-exited"
    assert "is no longer active" in recovered["failure"]["detail"]
    assert not runguard.lock_path(tmp_path).exists()


@requires_dirfd
@pytest.mark.parametrize("replacement_write_fails", [False, True])
def test_retention_diagnostics_do_not_leak_across_reused_output_directory(
    tmp_path, monkeypatch, replacement_write_fails
):
    run_dir = tmp_path / "custom-output"
    run_dir.mkdir()
    run_json = run_dir / "run.json"
    sidecar = run_dir / "retention-diagnostics.json"
    both_started = threading.Barrier(2)
    retained = runguard.RetainRunLockError("old receipt unavailable")
    budget_reason = "old run budget denial"

    def worker(cli_ref, *args, **kwargs):
        both_started.wait(timeout=5)
        if cli_ref == "codex":
            raise run_budget.BudgetPolicyError(
                budget_reason, code="budget_denied", dimension="tokens", exhausted=True, request_id="req-reuse"
            )
        raise retained

    def dispatch():
        run_transport.dispatch(
            [
                run_transport.Assignment(worker="reviewer", task="review", stage=1),
                run_transport.Assignment(worker="coder", task="inspect", stage=1),
            ],
            _roster(),
            build_prompt=lambda *args, **kwargs: "inspect",
            run_appserver_worker=lambda *args, **kwargs: pytest.fail("unused app-server"),
            event_writer=lambda *args, **kwargs: None,
            cwd=tmp_path,
            output_dir=run_dir,
        )

    monkeypatch.setattr(agents, "run_agent", worker)
    monkeypatch.setattr(run_transport, "as_completed", lambda futures: iter(futures))
    run_json.write_text(json.dumps({"status": "dispatching"}))
    with pytest.raises(runguard.RetainRunLockError):
        with runguard.run_lock(tmp_path, run_dir=run_dir):
            first_owner = runguard.read_lock_owner(runguard.lock_path(tmp_path))
            dispatch()
    old_sidecar = sidecar.read_bytes()
    with monkeypatch.context() as recovery:
        recovery.setattr(runguard, "_pid_is_active", lambda pid: False)
        assert runguard.recover_stale_run(tmp_path, run_dir) is True
    assert "budget-policy: worker dispatch denied" in json.loads(run_json.read_text())["failure"]["detail"]

    retained = runguard.RetainRunLockError("new receipt unavailable")
    budget_reason = "new run budget denial"
    write_attempts = []
    write_json = localio.write_json

    def fail_replacement(path, payload):
        if path == sidecar:
            write_attempts.append(path)
            raise OSError("diagnostic disk full")
        write_json(path, payload)

    run_json.write_text(json.dumps({"status": "dispatching"}))
    original_receipt = run_json.read_bytes()
    with pytest.raises(runguard.RetainRunLockError) as caught:
        with runguard.run_lock(tmp_path, run_dir=run_dir):
            second_owner = runguard.read_lock_owner(runguard.lock_path(tmp_path))
            assert second_owner["owner_token"] != first_owner["owner_token"]
            if replacement_write_fails:
                monkeypatch.setattr(localio, "write_json", fail_replacement)
                dispatch()
            else:
                raise retained
    assert caught.value is retained
    assert run_json.read_bytes() == original_receipt
    assert sidecar.read_bytes() == old_sidecar
    assert write_attempts == ([sidecar] if replacement_write_fails else [])
    monkeypatch.setattr(runguard, "_pid_is_active", lambda pid: False)
    assert runguard.recover_stale_run(tmp_path, run_dir) is True
    recovered = json.loads(run_json.read_text())
    assert recovered["status"] == "failed"
    assert recovered["failure"]["detail"].endswith("is no longer active")
    assert "budget-policy: worker dispatch denied" not in recovered["error"]
    assert not runguard.lock_path(tmp_path).exists()


@requires_dirfd
@pytest.mark.parametrize("kind", ["symlink", "fifo"])
def test_stale_recovery_rejects_unsafe_retention_sidecars(tmp_path, kind):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    run_json = run_dir / "run.json"
    run_json.write_text(json.dumps({"status": "dispatching"}))
    with pytest.raises(runguard.RetainRunLockError):
        with runguard.run_lock(tmp_path, run_dir=run_dir):
            owner = runguard.read_lock_owner(runguard.lock_path(tmp_path))
            raise runguard.RetainRunLockError("receipt unavailable")
    sidecar = run_dir / "retention-diagnostics.json"
    outside = tmp_path / "outside.json"
    outside_bytes = json.dumps({"owner_token": owner["owner_token"], "diagnostics": ["outside diagnostic"]}).encode()
    outside.write_bytes(outside_bytes)
    if kind == "fifo":
        make_fifo(sidecar)
    else:
        sidecar.symlink_to(outside)
    script = (
        "import sys; from pathlib import Path; from brigade import runguard; "
        "runguard._pid_is_active = lambda pid: False; "
        "assert runguard.recover_stale_run(Path(sys.argv[1]), Path(sys.argv[2]))"
    )
    try:
        result = subprocess.run(
            [sys.executable, "-c", script, str(tmp_path), str(run_dir)], capture_output=True, text=True, timeout=10
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"stale recovery blocked on {kind} diagnostic sidecar")
    assert result.returncode == 0, result.stderr
    recovered = json.loads(run_json.read_text())
    assert recovered["status"] == "failed"
    assert recovered["failure"]["detail"].endswith("is no longer active")
    assert "outside diagnostic" not in recovered["error"]
    assert outside.read_bytes() == outside_bytes
    assert not runguard.lock_path(tmp_path).exists()


@pytest.mark.parametrize("link", ["suppressed", "explicit-cause"])
def test_run_lock_ignores_hidden_historical_retention(tmp_path, link):
    with pytest.raises(RuntimeError, match="handled cleanup") as caught:
        with runguard.run_lock(tmp_path):
            try:
                raise runguard.RetainRunLockError("historical receipt failure")
            except runguard.RetainRunLockError:
                if link == "suppressed":
                    raise RuntimeError("handled cleanup") from None
                raise RuntimeError("handled cleanup") from ValueError("current cause")
    assert type(caught.value) is RuntimeError
    assert not runguard.lock_path(tmp_path).exists()


@pytest.mark.parametrize("depth,found", [(63, True), (64, False)])
def test_retention_chain_walk_is_bounded(depth, found):
    retained = runguard.RetainRunLockError("receipt unavailable")
    error = retained
    for _ in range(depth):
        wrapper = RuntimeError("cleanup")
        wrapper.__cause__ = error
        error = wrapper
    assert (runguard.retained_run_lock_error(error) is retained) == found
