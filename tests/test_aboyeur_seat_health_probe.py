from brigade import aboyeur
from brigade import agents
from brigade.roster import Agent, Roster
from brigade.seat_health import SeatHealthCheck, SeatHealthProbe


class FakeAdapter:
    def __init__(self, *, on_check=None):
        self.on_check = on_check

    def check(self, name, *, seat, roster, workspace, timeout_seconds):
        if self.on_check is not None:
            self.on_check(name, seat=seat, roster=roster, workspace=workspace)
        return SeatHealthCheck(name, "passed", "ok")


class RaisingProbe:
    def probe_roster(self, *args, **kwargs):
        raise RuntimeError("probe failed")


def _roster():
    return Roster(
        orchestrator="chef",
        agents={
            "chef": Agent("chef", "codex", "plan and synthesize"),
            "coder": Agent("coder", "codex", "write code"),
        },
        max_workers=1,
    )


def _stub_run_phases(monkeypatch):
    monkeypatch.setattr(
        aboyeur,
        "plan",
        lambda *args, **kwargs: [aboyeur.Assignment(worker="coder", task="implement")],
    )
    monkeypatch.setattr(
        aboyeur,
        "dispatch",
        lambda *args, **kwargs: [aboyeur.WorkerResult(worker="coder", task="implement", text="done", ok=True)],
    )
    monkeypatch.setattr(
        aboyeur,
        "_run_orchestrator",
        lambda *args, **kwargs: agents.AgentResult(text="final answer", ok=True),
    )


class RecordingProbe:
    """Wrap a healthy fixture probe while recording probe_roster kwargs."""

    def __init__(self):
        self.kwargs: dict[str, object] = {}
        self._probe = SeatHealthProbe(adapter=FakeAdapter())

    def probe_roster(self, roster, **kwargs):
        self.kwargs = kwargs
        return self._probe.probe_roster(roster, **kwargs)


def test_sandbox_override_upgrades_soft_declaration_to_hard_isolation():
    """#1173: a soft roster declaration is judged against the runtime override."""
    roster = Roster(
        orchestrator="chef",
        agents={"chef": Agent("chef", "codex", "plan and synthesize")},
        max_workers=1,
        sandbox="workspace-write",
    )
    probe = SeatHealthProbe(collect_executable_version=False)

    declared = probe._default_check(
        "isolation-compatibility", roster.agents["chef"], roster, None, 1.0, False, require_hard_isolation=True
    )
    assert declared.status == "failed"
    assert declared.cause_code == "unsafe-isolation"

    overridden = probe._default_check(
        "isolation-compatibility",
        roster.agents["chef"],
        roster,
        None,
        1.0,
        False,
        require_hard_isolation=True,
        sandbox="read-only",
    )
    assert overridden.status == "passed"
