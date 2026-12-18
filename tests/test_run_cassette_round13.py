"""Real-run retention and fallback stream isolation regressions."""

import json
from dataclasses import replace

import pytest

from brigade import aboyeur, agents, run_transport
from brigade.roster import Agent, Roster
from tests.run_test_helpers import run_aboyeur_guarded
from tests.test_run_cassette import _documents
from tests.test_run_cassette import auto_recording as auto_recording
from tests.test_run_transport_recovery import _invalid_final, _recovery_roster


@pytest.fixture
def recorded_run(tmp_path, monkeypatch):
    monkeypatch.setattr(agents, "run_agent", lambda *a, **kw: agents.AgentResult(text="answer", ok=True))

    def no_control_socket(self):
        raise aboyeur.run_control.ControlError("control socket unavailable under test")

    monkeypatch.setattr(aboyeur.run_control.ControlServer, "start", no_control_socket)
    roster = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="claude", role="plan"),
            "worker": Agent(name="worker", cli="codex", role="research"),
        },
    )

    def create(name):
        run = tmp_path / ".brigade" / "runs" / name
        assert (
            run_aboyeur_guarded(
                "coordinator task",
                roster,
                worker="worker",
                cwd=tmp_path,
                output_dir=run,
                read_only=True,
                route_enabled=False,
                code_graph_enabled=False,
            )
            == 0
        )
        metadata = json.loads((run / "run.json").read_text())
        assert "run_id" not in metadata
        assert metadata["started_at"].endswith("Z")
        assert any(d["privacy_class"] == "private" for d in _documents(run))
        return run

    return create


def test_fallback_appserver_omits_projection_from_another_seat_window(tmp_path, monkeypatch):
    roster = _recovery_roster()
    fallback = Agent(name="fallback", cli="codex", role="review")
    roster = replace(
        roster,
        agents={
            "grok-review": replace(roster.agents["grok-review"], invalid_final_fallback=fallback.name),
            fallback.name: fallback,
        },
    )
    monkeypatch.setattr(agents, "run_agent", lambda *a, **kw: _invalid_final())
    run = tmp_path / ".brigade" / "runs" / "current"
    events = run / "events"
    events.mkdir(parents=True)
    stream = events / "fallback.jsonl"
    stream.write_text('{"method":"turn/started","params":{}}\n')

    def worker(*args, **kwargs):
        with stream.open("a") as handle:
            handle.write('{"method":"turn/completed","params":{}}\n')
        return agents.AgentResult(text="fallback answer", ok=True, transport="codex-app-server")

    result = run_transport.dispatch(
        [run_transport.Assignment(worker="grok-review", task="Review the diff.")],
        roster,
        build_prompt=lambda *a, **kw: "review task",
        run_appserver_worker=worker,
        event_writer=lambda *a, **kw: None,
        appserver=object(),
        codex_transport="app-server",
        cwd=tmp_path,
        output_dir=run,
        read_only=True,
        direct=True,
    )[0]
    assert result.ok and result.text == "fallback answer"
    metadata = next(d for d in _documents(run) if d["privacy_class"] == "scrubbed")
    assert metadata["projection_status"] == "unavailable"
    assert "notification_projection" not in metadata
